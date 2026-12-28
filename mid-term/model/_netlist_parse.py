import re, itertools
import os as _os
_cands=['../rtl/recovered_netlist.v','recovered_netlist.v','netlist.v',
        _os.path.join(_os.getcwd(),'../rtl/recovered_netlist.v')]
_p=next((p for p in _cands if _os.path.exists(p)), _cands[0])
txt = open(_p).read()
def strip_c(s): return re.sub(r'/\*.*?\*/','',s)
S = strip_c(txt)

comb = {}
for m in re.finditer(r'assign\s+(n\d+|io_\d+_\d+_\d+)\s*=\s*(.*?);', S):
    comb[m.group(1)] = m.group(2).strip()
ff = {}
for m in re.finditer(r"always @\(posedge io_9_31_1\) if \((n\d+|1'b1)\) (n\d+|io_\d+_\d+_\d+) <= (n\d+|1'b0) \? 1'b0 : (n\d+);", S):
    en,q,rst,d = m.groups(); ff[q]=(en,rst,d)

# Parse BRAMs: name, RADDR list (MSB..LSB as written), RDATA list, RE, RCLKE
brams=[]
for _m in re.finditer(r'SB_RAM40_4K\s*#\((.*?)\)\s*(ram40_\d+_\d+)\s*\((.*?)\);', S, re.S):
    params,name,ports=_m.groups()
    def gettok(sig):
        mm=re.search(r'\.%s\(\{(.*?)\}\)'%sig, ports, re.S) or re.search(r'\.%s\((.*?)\)'%sig, ports, re.S)
        return [t.strip() for t in mm.group(1).split(',')]
    raddr=gettok('RADDR'); rdata=gettok('RDATA')
    re_=re.search(r'\.RE\((.*?)\)',ports).group(1).strip()
    rclke=re.search(r'\.RCLKE\((.*?)\)',ports).group(1).strip()
    inits={}
    for k,v in re.findall(r"\.INIT_([0-9A-F])\(\s*256'h([0-9a-fA-F]+)\)",params):
        inits[int(k,16)]=int(v,16)
    brams.append(dict(name=name,raddr=raddr,rdata=rdata,re=re_,rclke=rclke,inits=inits))

# Build S-box (256) from INIT under scatter convention
def build_sbox(inits, sel):
    bits=0
    for k in range(16): bits |= inits.get(k,0)<<(256*k)
    mem16=[(bits>>(16*w))&0xFFFF for w in range(256)]
    tab=[]
    for a in range(256):
        w=mem16[a>>1]
        if (a&1)==sel: b=sum(((w>>(2*i+1))&1)<<i for i in range(8))
        else:          b=sum(((w>>(2*i))&1)<<i for i in range(8))
        tab.append(b)
    return tab

ins_all=['io_9_31_1','io_19_31_1','io_17_31_0','io_16_31_0','io_13_31_1','io_18_31_1']
outs=['io_8_31_1','io_19_31_0','io_16_31_1']

# topo order of comb
tok=re.compile(r"n\d+|io_\d+_\d+_\d+|1'b[01]")
order=[]; seen=set(); temp=set()
import sys; sys.setrecursionlimit(1000000)
bram_out=set()
for b in brams: bram_out|= {x for x in b['rdata'] if x.startswith('n')}
def visit(nn):
    if nn in seen or nn not in comb: return
    if nn in temp: return
    temp.add(nn)
    for t in tok.findall(comb[nn]):
        if t in comb: visit(t)
    temp.discard(nn); seen.add(nn); order.append(nn)
for nn in list(comb): visit(nn)

def make_eval(expr):
    # to python
    e=expr
    e=re.sub(r"1'b1","1",e); e=re.sub(r"1'b0","0",e)
    e=e.replace('!','not_').replace('~','not_')
    # ternary a ? b : c  -> handle via regex to python (b if a else c). Expr is nested par, use transform.
    return e

# We'll evaluate expressions with a custom recursive-descent to avoid py ternary pain.
# Tokenize and parse Verilog expr: operators ? : , unary ! ~ , & | ^ , parentheses, nets, 0/1.
class P:
    def __init__(s,txt): s.t=re.findall(r"n\d+|io_\d+_\d+_\d+|1'b[01]|[?:()&|^!~]",txt); s.i=0
    def peek(s): return s.t[s.i] if s.i<len(s.t) else None
    def nextt(s): x=s.t[s.i]; s.i+=1; return x
    def parse(s): return s.cond()
    def cond(s):
        a=s.orr()
        if s.peek()=='?':
            s.nextt(); b=s.cond(); assert s.nextt()==':'; c=s.cond(); return ('?',a,b,c)
        return a
    def orr(s):
        a=s.xorr()
        while s.peek()=='|': s.nextt(); a=('|',a,s.xorr())
        return a
    def xorr(s):
        a=s.andd()
        while s.peek()=='^': s.nextt(); a=('^',a,s.andd())
        return a
    def andd(s):
        a=s.un()
        while s.peek()=='&': s.nextt(); a=('&',a,s.un())
        return a
    def un(s):
        if s.peek() in ('!','~'): s.nextt(); return ('!',s.un())
        return s.prim()
    def prim(s):
        x=s.peek()
        if x=='(': s.nextt(); e=s.cond(); assert s.nextt()==')'; return e
        return ('leaf',s.nextt())
ast={}
for nn in order: ast[nn]=P(comb[nn]).parse()

def ev(node, val):
    k=node[0]
    if k=='leaf':
        x=node[1]
        if x=="1'b1": return 1
        if x=="1'b0": return 0
        return val[x]
    if k=='!': return ev(node[1],val)^1
    if k=='&': return ev(node[1],val)&ev(node[2],val)
    if k=='|': return ev(node[1],val)|ev(node[2],val)
    if k=='^': return ev(node[1],val)^ev(node[2],val)
    if k=='?': return ev(node[2],val) if ev(node[1],val) else ev(node[3],val)

def simulate(mapping, sel, idx_reverse):
    # mapping: dict logical->pin
    SCK=mapping['SCK']; RSTN=mapping['RST_N']; MOSI=mapping['MOSI']
    CSN=mapping['NORM_CS_N']; START=mapping['START']; ENCDEC=mapping['ENC_DEC']
    MISO=mapping['MISO']; BUSY=mapping['BUSY']
    sbox=build_sbox(brams[0]['inits'], sel)
    val={p:0 for p in ins_all}
    for q in ff: val[q]=0
    for x in bram_out: val[x]=0
    for q in ff:
        if q not in val: val[q]=0
    for o in outs:
        if o not in val: val[o]=0
    ffval={q:0 for q in ff}
    bramval={x:0 for x in bram_out}
    def comb_eval():
        for nn in order:
            val[nn]=ev(ast[nn],val)
    def raddr_val(b):
        bits=b['raddr']  # MSB..LSB, len 11
        v=0
        for i,net in enumerate(bits):
            pos=10-i
            if net=="1'b0": bit=0
            elif net=="1'b1": bit=1
            else: bit=val.get(net,0)
            v|=bit<<pos
        return v
    def do_edge():
        # sample comb (val already settled), compute next
        nf={}
        for q,(en,rst,d) in ff.items():
            e = 1 if en=="1'b1" else val[en]
            r = 0 if rst=="1'b0" else val[rst]
            dd=val[d]
            nf[q]= (0 if r else dd) if e else ffval[q]
        nb={}
        for b in brams:
            re_=val.get(b['re'],0) if b['re'].startswith('n') else (1 if b['re']=="1'b1" else 0)
            rclke=val.get(b['rclke'],0) if b['rclke'].startswith('n') else 1
            addr=raddr_val(b)
            # idx8 from used (non-constant) bits in order MSB..LSB
            used=[10-i for i,net in enumerate(b['raddr']) if net not in ("1'b0","1'b1")]
            idxbits=[(addr>>p)&1 for p in used]  # MSB..LSB order of used positions
            if idx_reverse: idxbits=idxbits[::-1]
            idx=0
            for bit in idxbits: idx=(idx<<1)|bit
            idx&=0xFF
            out = sbox[idx] if (re_ and rclke) else 0
            # scatter out onto rdata nets (even positions used -> data bits 0..7)
            datanets=[net for net in b['rdata'] if net.startswith('n')]
            # rdata list is MSB..LSB (16). even output bits are positions 14,12,..0 -> but datanets are only the real ones in order as written (MSB..LSB)
            # They correspond to data bits [7..0] from MSB..LSB
            for j,net in enumerate(datanets):
                nb[net]=(out>>(7-j))&1
        for q in ff: ffval[q]=nf[q]
        for net in nb: bramval[net]=nb[net]
        # push bram outputs into val
        for net in bramval: val[net]=bramval[net]
    def settle():
        for q in ff: val[q]=ffval[q]
        for net in bramval: val[net]=bramval[net]
        comb_eval()
    def clk_pulse():
        settle(); do_edge(); settle()
    def set_in(**kw):
        for k,v in kw.items(): val[mapping[k]]=v

    # ---- Protocol per doc + python test ----
    # reset
    set_in(RST_N=1,NORM_CS_N=1,START=0); settle()
    set_in(RST_N=0); clk_pulse()
    set_in(RST_N=1); clk_pulse()
    # ingest 32 bits plaintext MSB first = 0x59C359C3
    pt=0x59C359C3
    set_in(ENC_DEC=0, NORM_CS_N=0)
    for i in range(32):
        bit=(pt>>(31-i))&1
        set_in(MOSI=bit); 
        clk_pulse()
    set_in(NORM_CS_N=1); settle()
    # start
    set_in(START=1); clk_pulse(); set_in(START=0)
    # run several cycles for BUSY to go through 4-cycle processing
    busytrace=[]
    for i in range(12):
        busytrace.append(val[mapping['BUSY']])
        clk_pulse()
    # readout 32 bits
    set_in(NORM_CS_N=0); 
    out=0
    for i in range(32):
        settle()
        b=val[mapping['MISO']]
        out=(out<<1)|b
        clk_pulse()
    set_in(NORM_CS_N=1)
    return out, busytrace

# search
likely = dict(SCK='io_9_31_1', RST_N='io_13_31_1', NORM_CS_N='io_18_31_1', START='io_17_31_0')
rest_in=['io_19_31_1','io_16_31_0']
# outputs: find equal pair later; try all assignments
target=0x9CD84392
found=[]
MISO='io_16_31_1'; BUSY='io_8_31_1'
for mosi,encdec in itertools.permutations(rest_in):
    for sel in (0,1):
        for idxr in (False,True):
            m=dict(likely); m.update(MOSI=mosi,ENC_DEC=encdec,MISO=MISO,BUSY=BUSY)
            try:
                out,bt=simulate(m,sel,idxr)
            except Exception as ex:
                print("err",ex); continue
            tag="HIT" if out==target else "   "
            print(f"{tag} MOSI={mosi} ENC_DEC={encdec} sel={sel} idxr={idxr} -> {out:08x} busy={bt[:8]}")
            if out==target: found.append((mosi,encdec,sel,idxr))
print('FOUND:',found)
