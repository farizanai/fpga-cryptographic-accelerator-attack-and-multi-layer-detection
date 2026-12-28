import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch, Rectangle
import matplotlib.font_manager as fm

# consistent palette
C_PS   = "#2B6CB0"   # blue - processing system
C_PL   = "#9B2C2C"   # red - programmable logic (untrusted)
C_DEF  = "#276749"   # green - defense
C_NEU  = "#4A5568"   # gray
C_LT   = "#EDF2F7"
C_BG   = "#FFFFFF"
plt.rcParams.update({'font.size':10,'font.family':'DejaVu Sans'})

def box(ax,x,y,w,h,text,fc,ec=None,tc='white',fs=10,bold=True,r=0.02):
    ec = ec or fc
    p=FancyBboxPatch((x,y),w,h,boxstyle=f"round,pad=0.01,rounding_size={r}",
                     fc=fc,ec=ec,lw=1.5,zorder=2)
    ax.add_patch(p)
    ax.text(x+w/2,y+h/2,text,ha='center',va='center',color=tc,
            fontsize=fs,fontweight='bold' if bold else 'normal',zorder=3,wrap=True)

def arrow(ax,x1,y1,x2,y2,text=None,color=C_NEU,style='-|>',lw=1.8,ls='-',off=0.0,tc=None):
    a=FancyArrowPatch((x1,y1),(x2,y2),arrowstyle=style,mutation_scale=16,
                      color=color,lw=lw,linestyle=ls,zorder=1,
                      connectionstyle="arc3,rad=%.2f"%off)
    ax.add_patch(a)
    if text:
        ax.text((x1+x2)/2,(y1+y2)/2,text,ha='center',va='center',
                fontsize=8.5,color=tc or color,fontweight='bold',
                bbox=dict(fc='white',ec='none',alpha=0.85,pad=1),zorder=4)

# ---------------- FIG 1: System architecture (PYNQ-Z1 CPS) ----------------
fig,ax=plt.subplots(figsize=(9.2,5.6)); ax.set_xlim(0,10); ax.set_ylim(0,10); ax.axis('off')
ax.text(5,9.6,"Trust-but-Verify CPS Node on PYNQ-Z1 (Zynq-7020)",ha='center',
        fontsize=13,fontweight='bold',color="#1A202C")

# PS box
box(ax,0.4,4.6,4.5,4.3,"",C_LT,ec=C_PS,tc='black',r=0.03)
ax.text(2.65,8.55,"PROCESSING SYSTEM (PS)\nARM Cortex-A9 · PYNQ / Python",ha='center',
        va='center',fontsize=9.5,fontweight='bold',color=C_PS)
box(ax,0.8,6.7,3.7,1.25,"Controller\n(drives accelerator over AXI)",C_PS,fs=9)
box(ax,0.8,5.0,3.7,1.35,"VERIFIER  (defense)\nKnown-Answer Challenge–Response\nIntegrity Monitor",C_DEF,fs=9)

# PL box
box(ax,5.1,4.6,4.5,4.3,"",C_LT,ec=C_PL,tc='black',r=0.03)
ax.text(7.35,8.55,"PROGRAMMABLE LOGIC (PL)\nFPGA fabric · untrusted 3rd-party IP",ha='center',
        va='center',fontsize=9.5,fontweight='bold',color=C_PL)
box(ax,5.5,6.4,3.7,1.6,"AXI-Lite Wrapper",C_NEU,fs=9)
box(ax,5.5,5.0,3.7,1.2,"Crypto Accelerator IP\n(golden  OR  Trojan-infected)",C_PL,fs=9)

# AXI link
arrow(ax,4.5,7.3,5.5,7.3,"AXI-Lite\n(MMIO)",color="#1A202C",style='<|-|>')
# verifier taps controller path
arrow(ax,2.65,6.7,2.65,6.35,color=C_DEF,style='-|>')

# bitstream provenance (supply chain)
box(ax,4.3,2.4,3.6,1.1,"Bitstream / 3rd-party IP\n(supply chain — may be tampered)",C_NEU,fs=9,r=0.03)
arrow(ax,6.1,3.5,6.8,4.6,"configures PL",color=C_PL,style='-|>',off=-0.15)

# alarm out
box(ax,0.8,2.6,3.0,0.9,"TRUST / UNTRUST\nverdict + alarm",C_DEF,fs=9,r=0.03)
arrow(ax,2.3,5.0,2.3,3.5,color=C_DEF,style='-|>')

ax.text(5,0.9,"Threat: a hidden Trojan in the opaque accelerator leaks the key on a rare trigger.\n"
              "Defense: the PS continuously authenticates the accelerator's behaviour from outside the FPGA.",
        ha='center',fontsize=8.6,color="#4A5568",style='italic')
plt.tight_layout(); plt.savefig("fig1_architecture.png",dpi=200,bbox_inches='tight',facecolor='white'); plt.close()

# ---------------- FIG 2: Trojan trigger + payload ----------------
fig,ax=plt.subplots(figsize=(9.2,4.8)); ax.set_xlim(0,10); ax.set_ylim(0,8); ax.axis('off')
ax.text(5,7.6,"Hardware Trojan: Trigger and Key-Exfiltration Payload",ha='center',
        fontsize=13,fontweight='bold',color="#1A202C")

box(ax,0.3,5.2,2.3,1.1,"32-bit operand\n(shift register)",C_NEU,fs=9)
box(ax,0.3,3.4,2.3,1.0,"ENC_DEC = 0\n(encrypt)",C_NEU,fs=9)
# comparator
box(ax,3.2,4.3,2.0,1.4,"TRIGGER\noperand == MAGIC\n& ~ENC_DEC & CS_idle",C_PL,fs=9)
arrow(ax,2.6,5.7,3.2,5.3,color=C_NEU)
arrow(ax,2.6,3.9,3.2,4.7,color=C_NEU)

# mux
box(ax,6.0,4.3,1.7,1.4,"PAYLOAD\nMUX",C_PL,fs=10)
arrow(ax,5.2,5.0,6.0,5.0,"trig",color=C_PL)
box(ax,3.2,2.1,2.0,1.0,"cipher(operand)\n(normal result)",C_DEF,fs=9)
box(ax,3.2,6.1,2.0,0.9,"KEY = 0x47021ED8\n(embedded secret)",C_PL,fs=9)
arrow(ax,5.2,6.5,6.4,5.7,"1",color=C_PL,off=-0.1)
arrow(ax,5.2,2.6,6.4,4.3,"0",color=C_DEF,off=0.1)

box(ax,8.1,4.3,1.6,1.4,"result reg\n→ MISO",C_NEU,fs=9)
arrow(ax,7.7,5.0,8.1,5.0,color=C_NEU)

ax.text(5,1.0,"On the rare MAGIC plaintext the mux substitutes the embedded key for the ciphertext,\n"
              "so the normal read-out streams the secret key off-chip.  Overhead: +13 LUT, +0 FF, +0 BRAM.",
        ha='center',fontsize=8.6,color="#4A5568",style='italic')
plt.tight_layout(); plt.savefig("fig2_trojan.png",dpi=200,bbox_inches='tight',facecolor='white'); plt.close()

# ---------------- FIG 3: Defense flow (challenge-response) ----------------
fig,ax=plt.subplots(figsize=(9.2,5.0)); ax.set_xlim(0,10); ax.set_ylim(0,9); ax.axis('off')
ax.text(5,8.6,"Defense: Black-Box Known-Answer Challenge–Response Monitor",ha='center',
        fontsize=13,fontweight='bold',color="#1A202C")
steps=[
 (1,"Boot / periodic tick",C_PS),
 (2,"PS sends secret test\nvectors  v1..vN  to IP",C_PS),
 (3,"IP returns  C_i = IP(v_i)",C_NEU),
 (4,"Compare to golden table\nG_i held privately in PS",C_DEF),
]
y=7.4
for n,t,c in steps:
    box(ax,1.0,y-0.55,5.2,1.0,f"{n}.  {t}",c,fs=9.5)
    if n<4: arrow(ax,3.6,y-0.55,3.6,y-1.05,color=C_NEU)
    y-=1.6
# branch
arrow(ax,3.6,y+0.55,3.6,y+0.15,color=C_NEU)
box(ax,1.0,y-0.9,2.4,0.95,"all match\n→ TRUST",C_DEF,fs=9.5)
box(ax,3.8,y-0.9,2.4,0.95,"any mismatch\n→ UNTRUST + alarm",C_PL,fs=9.5)
arrow(ax,3.0,y+0.15,2.2,y+0.05,color=C_DEF,style='-|>',off=0.2)
arrow(ax,4.2,y+0.15,5.0,y+0.05,color=C_PL,style='-|>',off=-0.2)

# side note: detects
box(ax,6.8,3.6,2.9,3.6,"Detects:\n• key-exfil payload\n  (output = const key)\n• output corruption\n• round-reduction\n• any golden-model\n  divergence\n\nNo FPGA-internal\naccess required.",C_LT,ec=C_DEF,tc='black',fs=8.8,bold=False,r=0.03)
plt.tight_layout(); plt.savefig("fig3_defense.png",dpi=200,bbox_inches='tight',facecolor='white'); plt.close()

# ---------------- FIG 4: Timeline / Gantt ----------------
fig,ax=plt.subplots(figsize=(9.4,3.6))
tasks=[
 ("Proposal & setup (Vivado/PYNQ, AXI wrapper)","#2B6CB0",0,2),
 ("Attack on HW: Trojan bitstream + key exfil","#9B2C2C",2,2),
 ("Defense: challenge-response monitor","#276749",3,2.5),
 ("Evaluation: detection, overhead, stealth","#B7791F",4.5,2),
 ("Report + demo video + (paper draft)","#4A5568",6,2),
]
for i,(name,c,start,dur) in enumerate(tasks):
    ax.barh(i,dur,left=start,color=c,height=0.5,zorder=3)
    ax.text(start,i+0.38,name,va='bottom',ha='left',color=c,
            fontsize=8.6,fontweight='bold',zorder=4)
# milestones
for x,lbl in [(2,"Oct 25\nProposal"),(4,"Nov 5\nInterim-1\n(HW demo)"),(6,"Nov 20\nInterim-2"),(8,"Dec 13\nFinal")]:
    ax.axvline(x,color="#A0AEC0",ls='--',lw=1,zorder=1)
    ax.text(x,len(tasks)+0.30,lbl,ha='center',va='bottom',fontsize=7.5,color="#4A5568")
ax.set_xlim(0,8.4); ax.set_ylim(-0.6,len(tasks)+0.75)
ax.set_yticks([]); ax.set_xlabel("Project weeks",fontsize=9)
ax.set_title("Project Timeline & Milestones",fontsize=12,fontweight='bold',color="#1A202C",pad=22)
for s in ['top','right','left']: ax.spines[s].set_visible(False)
plt.tight_layout(); plt.savefig("fig4_timeline.png",dpi=200,bbox_inches='tight',facecolor='white'); plt.close()
print("figures written:")
import os
for f in sorted(os.listdir('.')):
    if f.endswith('.png'): print("  ",f,os.path.getsize(f),"bytes")
