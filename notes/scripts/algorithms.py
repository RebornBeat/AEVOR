#!/usr/bin/env python3
"""Checks docs/review/35_ALGORITHMS.md against 29 and writes its index (Part 11). usage: algorithms.py [--write]"""
import re, sys
import os; B=os.path.join(os.path.dirname(os.path.abspath(__file__)),'..','..','docs','review','')
r=open(B+'29_CANONICAL_DESIGN_RECORD.md').read(); a=open(B+'35_ALGORITHMS.md').read()
rules={}
sec=r[r.index('### 1.9 The rules by number'):r.index('**Superseded:** Tendermint')]
for m in re.finditer(r'^\| (D\d+) \| (.*?) \| [^|]* \|$',sec,re.M): rules[m[1]]=m[2]
reg=r[r.index('### 1.19 The rules register'):]; reg=reg[:reg.index('\n---')]
for m in re.finditer(r'^\| ([LUVXPCFRGTMSK]\d+) \| (.*?) \| [^|]* \| .* \|$',reg,re.M): rules[m[1]]=m[2]
env=r[r.index('### 1.7b Environments have versions'):r.index('### 1.7a Random values')]
for m in re.finditer(r'^\| (E\d+) \| (.*?) \| [^|]* \|$',env,re.M): rules[m[1]]=m[2]
body=a[:a.index('## 11. Which rule shapes what')]
algos={}; used={}
parts=re.split(r'^### (A\d+) (.*)$',body,flags=re.M)
for i in range(1,len(parts),3):
    n,title,text=parts[i],parts[i+1],parts[i+2]
    m=re.search(r'^\*Rules:\* (.*?)(?: \*Who, when:\*| \*State:\*)',text,re.M)
    if not m: sys.exit(f'{n} has no rules')
    algos[n]=title; line=m[1]
    ids=set(re.findall(r'\b([A-Z]\d+)\b',line))
    for p,x,q,y in re.findall(r'\b([A-Z])(\d+) to ([A-Z])(\d+)',line): ids|={f'{p}{k}' for k in range(int(x),int(y)+1)}
    if '*State:*' not in text: print(n,'has no state')
    for x in ids:
        if x in rules: used.setdefault(x,[]).append(n)
        elif not re.match(r'O|P\d',x): print(n,'names an unknown rule',x)
key=lambda x:('DLUVXPCFRGTMSKE'.index(x[0]),int(x[1:]))
missing=[x for x in sorted(rules,key=key) if x not in used]
print(len(rules),'rules,',len(algos),'algorithms; carried out by none:',missing)
nums=sorted(int(n[1:]) for n in algos); print('numbered without a gap:',nums==list(range(1,len(nums)+1)))
W=set(re.findall(r'^\| (W\d+) \|',body,re.M)); w_used={re.match(r'W\d+',x)[0] for x in re.findall(r'\bW\d+[a-c]?',body[:body.index('## 9. All weights')]+body[body.index('## 10. Testnet'):])}
print('weights in the table:',len(W),'· used but not in it:',sorted(w_used-W),'· in it but used nowhere:',sorted(W-w_used,key=lambda x:int(x[1:])))
refs=set(re.findall(r'\bA(\d+)\b',a)); print('algorithms referred to but missing:',sorted({int(x) for x in refs}-set(nums)))
secs=set(re.findall(r'^#+ (\d+(?:\.\d+[a-z]?)?)[ .]',r,re.M)); print('sections of 29 referred to but missing:',sorted(set(re.findall(r'§(\d+\.\d+[a-z]?)',a))-secs))
# every section of 29, not only every numbered rule
NO_STEPS={'0':'overview','0.1':'overview','0.2':'overview','0.3':'versions','0.4':'overview','1':'heading','2':'heading','3':'heading','4':'heading','5':'heading','9':'decisions, table above','9.1':'history','9.2':'history',
 '1.0a':'reasons: why it is sound','1.0m':'definition and words','1.9':'the numbered rules, table above','1.15':'what the rules settle, and what lies outside them','1.16':'beside other networks','1.19':'the register, table above','2.1':'what adds up, and what limits it','2.3':'where time goes','2.4':'one root for each checkpoint: §4.1','6.4':'whether it is more than needed'}
heads=re.findall(r'^#{2,4} (?:§)?(\d+(?:\.\d+)*[a-z]?)\.? .+$',r,re.M)
lines={n:re.search(r'^\*Rules:\* (.*?)(?: \*Who, when:\*| \*State:\*)',t,re.M)[1] for n,t in zip(parts[1::3],parts[3::3])}
def sections(line):
    out=set(re.findall(r'§(\d+(?:\.\d+)?[a-z]?)',line))
    for x,y in re.findall(r'§(\d+\.\d+) to §(\d+\.\d+)',line):
        c=x.split('.')[0]; out|={f'{c}.{k}' for k in range(int(x.split('.')[1]),int(y.split('.')[1])+1)}
    return out
by_sec={}
for n,l in lines.items():
    for x in sections(l): by_sec.setdefault(x,[]).append(n)
print('sections of 29 without an algorithm and without a reason:',[h for h in heads if h not in by_sec and h not in NO_STEPS])
print('given a reason though an algorithm names them:',[h for h in NO_STEPS if h in by_sec])
dec=r[r.index('## 9. The decisions of the final review'):r.index('### 9.1')]
decisions={}
for m in re.finditer(r'^\| (F-\d+) ([^|]*?)\|([^|]*)\|',dec,re.M): decisions[m[1]]=(m[2].strip() or 'Withdrawn',m[3])
NO_DEC={'F-4':'none on results: A9, A24','F-6':'information: A29','F-11':'code without a user: which algorithm needs it says CHECKLIST R-120','F-20':'none on what is true: A9, A24','F-26':'none is called final: A29','F-40':'withdrawn'}
by_dec={}
for f,(title,text) in decisions.items():
    named=[n for n,l in lines.items() if re.search(re.escape(f)+r'\b',l)]
    if not named and f not in NO_DEC:
        want=set(re.findall(r'§(\d+(?:\.\d+)?[a-z]?)',text)); named=[n for n,l in lines.items() if want&sections(l)]
    by_dec[f]=named
print(len(decisions),'decisions; without an algorithm and without a reason:',[f for f in decisions if not by_dec[f] and f not in NO_DEC])
if '--write' in sys.argv:
    names={'D':'The numbered rules (§1.9)','L':'Lanes, homes and strands','U':'How everything enters (§1.4a)','K':'Privacy','V':'Validity and calculating along','X':'Objects and crossing','P':'Previews','C':'Checkpoints','F':'Attention, flags, neighbourhoods','R':'Validators','G':'Governance','T':'Time and chance','M':'Money','S':'Punishment','E':'Environments (§1.7b)'}
    def short(t):
        t=re.sub(r'\*\*|☑|☐','',t); t=re.sub(r' \((owner|§)[^)]*\)','',t)
        first=re.split(r'(?<=[.:;]) ',t)[0].rstrip('.:;')
        return first if len(first)<=150 else first[:147].rsplit(' ',1)[0]+' …'
    out=[]; group=None
    for x in sorted(rules,key=key):
        if x[0]!=group:
            group=x[0]; out+=['',f'**{names[group]}**','','| Rule | In short | Algorithms |','|---|---|---|']
        out.append(f"| {x} | {short(rules[x])} | {', '.join(sorted(used.get(x,['–']),key=lambda n:int(n[1:])))} |")
    num=lambda n:int(n[1:])
    more='\n**The decisions (§9)**\n\n| Decision | Algorithms |\n|---|---|\n'+''.join(f"| {f} {t[0]} | {', '.join(sorted(by_dec[f],key=num)) or NO_DEC[f]} |\n" for f,t in decisions.items())
    more+='\n**The sections**\n\n| Section | Algorithms |\n|---|---|\n'+''.join(f"| §{h} | {', '.join(sorted(by_sec[h],key=num))} |\n" for h in dict.fromkeys(heads) if h in by_sec)
    more+='\nWithout steps of their own: '+' · '.join(f'§{h} ({w})' for h,w in NO_STEPS.items() if h in heads)+'.\n'
    head=a[:a.index('## 11. Which rule shapes what')]
    a=head+'## 11. Which rule shapes what\n\nEvery rule of `29` (§1.9, §1.7b and the register of §1.19), every decision (§9) and every section, with the algorithms that carry it out. Made by script from the *Rules* lines above, so that nothing can be left out unseen.\n'+'\n'.join(out)+'\n'+more
    open(B+'35_ALGORITHMS.md','w').write(a); print('index written')
