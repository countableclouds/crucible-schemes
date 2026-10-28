"""Render supplied attack ceilings, never silently interpreting them as hardness.

Run after: python3 -m crucible_security build --output reports/security
Plot dependency: matplotlib==3.10.7. No submitted attack is executed.
"""
import json
import math
from pathlib import Path
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator

ROOT = Path(__file__).resolve().parents[3]
OUT = Path(__file__).resolve().parent
data = json.loads((ROOT/'reports/security/bounds.json').read_text())
series = {(s['scheme'],s['release']):s for s in data['series']}


def points(identity):
    return [c for c in series[identity]['configurations'] if c['supplied_bound']]


def ys(rows):
    return [r['supplied_bound']['log2_gates_upper_bound'] for r in rows]


plt.rcParams.update({'svg.hashsalt':'crucible-security-curves-v1',
                     'font.family':'DejaVu Sans','font.size':10,'axes.spines.top':False,
                     'axes.spines.right':False,'axes.labelcolor':'#334947','text.color':'#163c35',
                     'axes.edgecolor':'#aebbb7','xtick.color':'#50615c','ytick.color':'#50615c'})
fig,axes=plt.subplots(2,2,figsize=(13.6,9.4))
fig.subplots_adjust(left=.08,right=.97,bottom=.15,top=.85,hspace=.43,wspace=.23)
fig.suptitle('Generated attack-cost curves',x=.08,y=.965,ha='left',fontsize=23,fontweight='bold')
fig.text(.08,.918,'306 supplied records · 206 configurations · classical RAM gate accounting',fontsize=12)
fig.text(.08,.888,'Finite attack ceilings at ≥75% IND-CCA win probability. Independent mathematical review pending.',fontsize=10,color='#7b5228')

rows=points(('teaching-dh-kem','7'))
axes[0,0].scatter([int(r['parameters']['p'],16).bit_length() for r in rows],ys(rows),s=17,color='#236c5d')
axes[0,0].set(title='Finite-field DH · deterministic BSGS',xlabel='Public modulus bits')

rows=points(('rsa-kem','4'))
axes[0,1].scatter([r['parameters']['modulus_bits'] for r in rows],ys(rows),s=17,color='#8c6c43')
axes[0,1].set(title='RSA · complete trial division (very loose)',xlabel='Modulus bits')

rows=points(('dhkem-x25519','curve-compressed-v2'))
axes[1,0].scatter([math.log2(r['parameters']['q']) for r in rows],ys(rows),s=17,color='#236c5d',label='50 custom curves')
published=points(('dhkem-x25519','1'))[0]
axes[1,0].scatter([252],ys([published]),s=100,marker='*',color='#bc642e',label='RFC 9180 X25519')
axes[1,0].set(title='Elliptic-curve DH · complete-point BSGS',xlabel='log₂ subgroup order')
axes[1,0].legend(frameon=False,loc='upper left',fontsize=9)

rows=points(('classic-mceliece','length-research-v1'))
for method,color,label in [('tail','#498271','Research: tail search'),('weight','#236c5d','Research: weight search')]:
    subset=[r for r in rows if '-'+method+'-' in r['supplied_bound']['record_id']]
    axes[1,1].scatter([r['parameters']['n'] for r in subset],ys(subset),s=17,color=color,label=label)
published=points(('classic-mceliece','20221023-oqs016-v1'))
lengths=[int(r['parameters']['parameter_set'].split('-')[-1][:4]) for r in published]
axes[1,1].scatter(lengths,ys(published),s=55,marker='D',color='#bc642e',label='5 published profiles')
axes[1,1].set(title='McEliece · complete syndrome search (very loose)',xlabel='Code length n; published profiles also vary m and t')
axes[1,1].legend(frameon=False,loc='upper left',fontsize=8)

for ax in axes.flat:
    ax.set_ylabel('log₂ RAM-gate upper bound')
    ax.grid(axis='y',color='#e4eae6',linewidth=.8)
    ax.set_axisbelow(True)
    ax.yaxis.set_major_locator(MaxNLocator(5))

fig.text(.08,.075,'Higher ceilings do not prove stronger security. Each point is an exact admitted configuration; there is no interpolation.',fontsize=10)
fig.text(.08,.049,'Bounds come from finite mathematical cost formulas. The exponentially large attacks were not executed.',fontsize=10)
fig.savefig(OUT/'curves.png',dpi=170,facecolor='white')
fig.savefig(OUT/'curves.svg',facecolor='white',metadata={'Date':None})
print(OUT/'curves.png')
