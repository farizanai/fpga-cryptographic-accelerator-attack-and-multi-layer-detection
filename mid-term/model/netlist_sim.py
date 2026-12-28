import os
import re, json
src=open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'_netlist_parse.py')).read(); src=src[:src.find("# search")]
_ns={}; exec(src,_ns)
ff=_ns['ff']; order=_ns['order']; ast=_ns['ast']; brams=_ns['brams']
ins_all=_ns['ins_all']; outs=_ns['outs']; bram_out=_ns['bram_out']
def _emit(node):
    k=node[0]
    if k=='leaf':
        x=node[1]
        return "1" if x=="1'b1" else ("0" if x=="1'b0" else f"v['{x}']")
    if k=='!': return f"({_emit(node[1])}^1)"
    if k=='&': return f"({_emit(node[1])}&{_emit(node[2])})"
    if k=='|': return f"({_emit(node[1])}|{_emit(node[2])})"
    if k=='^': return f"({_emit(node[1])}^{_emit(node[2])})"
    if k=='?': return f"({_emit(node[2])} if {_emit(node[1])} else {_emit(node[3])})"
_lines=["def comb_eval(v):"]+[f"    v['{nn}']={_emit(ast[nn])}" for nn in order]
_g={}; exec("\n".join(_lines),_g); comb_eval=_g['comb_eval']
def build_tab():
    INIT={}
    for k,v in re.findall(r"\.INIT_([0-9A-F])\(\s*256'h([0-9a-fA-F]+)\)",open(next((p for p in ['../rtl/recovered_netlist.v','recovered_netlist.v','netlist.v'] if os.path.exists(p)),'../rtl/recovered_netlist.v')).read()):
        if int(k,16) not in INIT: INIT[int(k,16)]=int(v,16)
    bits=0
    for k in range(16): bits|=INIT.get(k,0)<<(256*k)
    mem16=[(bits>>(16*w))&0xFFFF for w in range(256)]
    tab=[0]*512
    for A in range(512):
        col=(A>>8)&1; w=mem16[A&0xFF]
        tab[A]=sum(((w>>(2*i+(1 if col else 0)))&1)<<i for i in range(8))
    return tab
TAB=build_tab()
MAP=dict(SCK='io_9_31_1',RST_N='io_13_31_1',MISO='io_16_31_1',BUSY='io_8_31_1',
         MOSI='io_16_31_0',NORM_CS_N='io_17_31_0',START='io_18_31_1',ENC_DEC='io_19_31_1')
raddr_nets=[b['raddr'] for b in brams]; rdata_nets=[[n for n in b['rdata'] if n.startswith('n')] for b in brams]
re_nets=[b['re'] for b in brams]; rclke_nets=[b['rclke'] for b in brams]; ffitems=list(ff.items())
class FSim:
    __slots__=('v','ffv','bv')
    def __init__(self):
        self.v={p:0 for p in ins_all}
        for q in ff: self.v[q]=0
        for x in bram_out: self.v[x]=0
        for o in outs:
            if o not in self.v: self.v[o]=0
        self.ffv={q:0 for q in ff}; self.bv={x:0 for x in bram_out}
    def settle(self):
        v=self.v
        for q in self.ffv: v[q]=self.ffv[q]
        for n in self.bv: v[n]=self.bv[n]
        comb_eval(v)
    def edge(self):
        v=self.v; nf={}
        for q,(en,rst,d) in ffitems:
            e=1 if en=="1'b1" else v[en]; r=0 if rst=="1'b0" else v[rst]
            nf[q]=(0 if r else v[d]) if e else self.ffv[q]
        nb={}
        for bi in range(4):
            RE=1 if re_nets[bi]=="1'b1" else v.get(re_nets[bi],0)
            RC=1 if rclke_nets[bi]=="1'b1" else v.get(rclke_nets[bi],0)
            A=0
            for i,net in enumerate(raddr_nets[bi]):
                bit=0 if net=="1'b0" else (1 if net=="1'b1" else v.get(net,0)); A|=bit<<(10-i)
            A&=0x1FF; out=TAB[A] if (RE and RC) else 0
            for j,net in enumerate(rdata_nets[bi]): nb[net]=(out>>(7-j))&1
        for q in self.ffv: self.ffv[q]=nf[q]
        for n in nb: self.bv[n]=nb[n]
    def pulse(self): self.settle(); self.edge(); self.settle()
    def s(self,**kw):
        for k,val in kw.items(): self.v[MAP[k]]=val
def process(word, enc=0, proc=7):
    sim=FSim()
    sim.s(RST_N=1,NORM_CS_N=1,START=0,ENC_DEC=0,MOSI=0); sim.settle()
    sim.s(RST_N=0); sim.pulse(); sim.s(RST_N=1); sim.pulse()
    sim.s(NORM_CS_N=0)
    for i in range(32): sim.s(MOSI=(word>>(31-i))&1); sim.pulse()
    sim.s(NORM_CS_N=1); sim.settle()
    sim.s(ENC_DEC=enc); sim.s(START=1); sim.pulse(); sim.s(START=0)
    for i in range(proc): sim.pulse()
    sim.s(NORM_CS_N=0); out=0
    for i in range(32): sim.s(MOSI=0); sim.pulse(); out=(out<<1)|sim.v[MAP['MISO']]
    return out
