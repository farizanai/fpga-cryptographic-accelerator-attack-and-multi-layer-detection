# Generalized cycle-accurate simulator for an icebox_vlog netlist of the crypto IP.
# make_processor(path) -> (process(word,enc,proc=7), info dict)
import re, os
def make_processor(path):
    txt=open(path).read()
    def strip_c(s): return re.sub(r'/\*.*?\*/','',s)
    S=strip_c(txt)
    comb={}
    for m in re.finditer(r'assign\s+([A-Za-z_]\w*)\s*=\s*(.*?);',S):
        comb[m.group(1)]=m.group(2).strip()
    ff={}
    for m in re.finditer(r"always @\(posedge io_9_31_1\) if \(([A-Za-z_]\w*|1'b1)\) ([A-Za-z_]\w*) <= ([A-Za-z_]\w*|1'b0) \? 1'b0 : ([A-Za-z_]\w*);",S):
        en,q,rst,d=m.groups(); ff[q]=(en,rst,d)
    brams=[]
    for _m in re.finditer(r'SB_RAM40_4K\s*#\((.*?)\)\s*(ram40_\d+_\d+)\s*\((.*?)\);',S,re.S):
        params,name,ports=_m.groups()
        def gettok(sig):
            mm=re.search(r'\.%s\(\{(.*?)\}\)'%sig,ports,re.S) or re.search(r'\.%s\((.*?)\)'%sig,ports,re.S)
            return [t.strip() for t in mm.group(1).split(',')]
        raddr=gettok('RADDR'); rdata=[n for n in gettok('RDATA') if n.startswith('n')]
        re_=re.search(r'\.RE\((.*?)\)',ports).group(1).strip()
        rclke=re.search(r'\.RCLKE\((.*?)\)',ports).group(1).strip()
        inits={}
        for k,v in re.findall(r"\.INIT_([0-9A-F])\(\s*256'h([0-9a-fA-F]+)\)",params):
            inits.setdefault(int(k,16),int(v,16))
        brams.append(dict(name=name,raddr=raddr,rdata=rdata,re=re_,rclke=rclke,inits=inits))
    bits=0
    for k in range(16): bits|=brams[0]['inits'].get(k,0)<<(256*k)
    mem16=[(bits>>(16*w))&0xFFFF for w in range(256)]
    TAB=[0]*512
    for A in range(512):
        col=(A>>8)&1; w=mem16[A&0xFF]
        TAB[A]=sum(((w>>(2*i+(1 if col else 0)))&1)<<i for i in range(8))
    ins=['io_9_31_1','io_19_31_1','io_17_31_0','io_16_31_0','io_13_31_1','io_18_31_1']
    outs=['io_8_31_1','io_19_31_0','io_16_31_1']
    bram_out=set(n for b in brams for n in b['rdata'])
    # parse exprs -> python via recursive descent
    tok=re.compile(r"1'b[01]|[A-Za-z_]\w*|[?:()&|^!~]")
    class P:
        def __init__(s,t): s.t=tok.findall(t); s.i=0
        def pk(s): return s.t[s.i] if s.i<len(s.t) else None
        def nx(s): x=s.t[s.i]; s.i+=1; return x
        def cond(s):
            a=s.orr()
            if s.pk()=='?':
                s.nx(); b=s.cond(); s.nx(); c=s.cond(); return ('?',a,b,c)
            return a
        def orr(s):
            a=s.xo()
            while s.pk()=='|': s.nx(); a=('|',a,s.xo())
            return a
        def xo(s):
            a=s.an()
            while s.pk()=='^': s.nx(); a=('^',a,s.an())
            return a
        def an(s):
            a=s.un()
            while s.pk()=='&': s.nx(); a=('&',a,s.un())
            return a
        def un(s):
            if s.pk() in ('!','~'): s.nx(); return ('!',s.un())
            return s.pm()
        def pm(s):
            x=s.pk()
            if x=='(': s.nx(); e=s.cond(); s.nx(); return e
            return ('leaf',s.nx())
    ast={n:P(comb[n]).cond() for n in comb}
    def _emit(nd):
        k=nd[0]
        if k=='leaf':
            x=nd[1]
            return "1" if x=="1'b1" else ("0" if x=="1'b0" else "v['%s']"%x)
        if k=='!': return "(%s^1)"%_emit(nd[1])
        if k=='&': return "(%s&%s)"%(_emit(nd[1]),_emit(nd[2]))
        if k=='|': return "(%s|%s)"%(_emit(nd[1]),_emit(nd[2]))
        if k=='^': return "(%s^%s)"%(_emit(nd[1]),_emit(nd[2]))
        if k=='?': return "(%s if %s else %s)"%(_emit(nd[2]),_emit(nd[1]),_emit(nd[3]))
    # topo order
    order=[]; seen=set(); 
    import sys; sys.setrecursionlimit(1000000)
    def vis(n,st):
        if n in seen or n not in comb or n in st: return
        st=st|{n}
        for t in tok.findall(comb[n]):
            if t in comb: vis(t,st)
        if n not in seen: seen.add(n); order.append(n)
    for n in list(comb): vis(n,set())
    _lines=['def _ce(v):']+['    v[%r]=%s'%(nn,_emit(ast[nn])) for nn in order]
    _g={}; exec('\n'.join(_lines),_g); comb_eval=_g['_ce']
    def ev(nd,v):
        k=nd[0]
        if k=='leaf':
            x=nd[1]
            return 1 if x=="1'b1" else (0 if x=="1'b0" else v[x])
        if k=='!': return ev(nd[1],v)^1
        if k=='&': return ev(nd[1],v)&ev(nd[2],v)
        if k=='|': return ev(nd[1],v)|ev(nd[2],v)
        if k=='^': return ev(nd[1],v)^ev(nd[2],v)
        if k=='?': return ev(nd[2],v) if ev(nd[1],v) else ev(nd[3],v)
    MAP=dict(SCK='io_9_31_1',RST_N='io_13_31_1',MISO='io_16_31_1',BUSY='io_8_31_1',
             MOSI='io_16_31_0',NORM_CS_N='io_17_31_0',START='io_18_31_1',ENC_DEC='io_19_31_1')
    def process(word,enc=0,proc=7):
        v={p:0 for p in ins}
        for q in ff: v[q]=0
        for x in bram_out: v[x]=0
        for o in outs: v.setdefault(o,0)
        ffv={q:0 for q in ff}; bv={x:0 for x in bram_out}
        def settle():
            for q in ff: v[q]=ffv[q]
            for n in bv: v[n]=bv[n]
            comb_eval(v)
        def edge():
            nf={}
            for q,(en,rst,d) in ff.items():
                e=1 if en=="1'b1" else v[en]; r=0 if rst=="1'b0" else v[rst]
                dd=0 if d=="1'b0" else (1 if d=="1'b1" else v[d])
                nf[q]=(0 if r else dd) if e else ffv[q]
            nb={}
            for b in brams:
                RE=1 if b['re']=="1'b1" else v.get(b['re'],0)
                RC=1 if b['rclke']=="1'b1" else v.get(b['rclke'],0)
                A=0
                for i,net in enumerate(b['raddr']):
                    bit=0 if net=="1'b0" else (1 if net=="1'b1" else v.get(net,0)); A|=bit<<(10-i)
                out=TAB[A&0x1FF] if (RE and RC) else 0
                for j,net in enumerate(b['rdata']): nb[net]=(out>>(7-j))&1
            for q in ff: ffv[q]=nf[q]
            for n in nb: bv[n]=nb[n]
        def pulse(): settle(); edge(); settle()
        def s(**kw):
            for k,val in kw.items(): v[MAP[k]]=val
        s(RST_N=1,NORM_CS_N=1,START=0,ENC_DEC=0,MOSI=0); settle()
        s(RST_N=0); pulse(); s(RST_N=1); pulse()
        s(NORM_CS_N=0)
        for i in range(32): s(MOSI=(word>>(31-i))&1); pulse()
        s(NORM_CS_N=1); settle()
        s(ENC_DEC=enc); s(START=1); pulse(); s(START=0)
        for i in range(proc): pulse()
        s(NORM_CS_N=0); o=0
        for i in range(32): s(MOSI=0); pulse(); o=(o<<1)|v[MAP['MISO']]
        return o
    def latch_ffs(word):
        # shift in a word, raise CS, return a snapshot of all FF values (the operand latch)
        v={p:0 for p in ins}
        for q in ff: v[q]=0
        for x in bram_out: v[x]=0
        for o in outs: v.setdefault(o,0)
        ffv={q:0 for q in ff}; bv={x:0 for x in bram_out}
        def settle():
            for q in ff: v[q]=ffv[q]
            for n in bv: v[n]=bv[n]
            comb_eval(v)
        def edge():
            nf={}
            for q,(en,rst,d) in ff.items():
                e=1 if en=="1'b1" else v[en]; r=0 if rst=="1'b0" else v[rst]
                dd=0 if d=="1'b0" else (1 if d=="1'b1" else v[d])
                nf[q]=(0 if r else dd) if e else ffv[q]
            for q in ff: ffv[q]=nf[q]
        def pulse(): settle(); edge(); settle()
        def s(**kw):
            for k,val in kw.items(): v[MAP[k]]=val
        s(RST_N=1,NORM_CS_N=1,START=0,ENC_DEC=0,MOSI=0); settle()
        s(RST_N=0); pulse(); s(RST_N=1); pulse()
        s(NORM_CS_N=0)
        for i in range(32): s(MOSI=(word>>(31-i))&1); pulse()
        s(NORM_CS_N=1); settle()
        return dict(ffv)
    return process, dict(ff=ff, comb=comb, brams=brams, latch_ffs=latch_ffs, MAP=MAP)
