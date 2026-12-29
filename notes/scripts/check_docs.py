#!/usr/bin/env python3
"""Checks the documents of AEVOR against each other. Prints only what is wrong, and at the end how much was looked at."""
import re, subprocess, hashlib, os, sys
os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)),'..','..'))
bad=0
def say(*x):
    global bad; bad+=1; print('✗',*x)
rd=lambda p:open(p).read()
d=rd('docs/review/29_CANONICAL_DESIGN_RECORD.md'); e=rd('docs/review/ETERNAL_REVIEW.md'); c=rd('docs/review/CHECKLIST.md'); a=rd('docs/review/35_ALGORITHMS.md')
own=e[:e.index('# Addition of 2026-12-28')]
if hashlib.sha256(own.encode()).hexdigest()[:20]!='9bdd4fbb8dc19f97fe67': say('the owner\'s part of the Eternal Review has changed')
Ds=[int(x) for x in re.findall(r'^\| D(\d+) \|',d,re.M)]
if sorted(set(Ds))!=list(range(1,max(Ds)+1)): say('rules D missing',sorted(set(range(1,max(Ds)+1))-set(Ds)))
Fs=sorted({int(x) for x in re.findall(r'^\| F-(\d+) ',d,re.M)})
if Fs!=list(range(1,max(Fs)+1)): say('decisions F missing',sorted(set(range(1,max(Fs)+1))-set(Fs)))
files=subprocess.run(['git','ls-files','-co','--exclude-standard'],capture_output=True,text=True).stdout.split('\n')
md=[f for f in files if f.endswith('.md')]; rs=[f for f in files if f.endswith('.rs')]
old={'docs/review/CHECKLIST_REVIEW_ARCHIVE.md','docs/review/CHANGELOG.md'}
# sections of 29 that are named and do not exist
secs=set(re.findall(r'^#{2,4} (?:§)?(\d+(?:\.\d+)*[a-z]?)[. ]',d,re.M))
for f in ['docs/review/29_CANONICAL_DESIGN_RECORD.md','docs/review/35_ALGORITHMS.md','docs/MASTER_PROMPT.md','README.md']:
    for x in set(re.findall(r'§(\d+\.\d+[a-z]?)',rd(f))):
        if x not in secs and not f.endswith('README.md') and not x.startswith('17.') and x not in ('0.0',): say(f,'names §'+x+', which 29 does not have')
# items named and not in the checklist
items=set(re.findall(r'\*\*(R-\d+|P-\d+)\b',c))|set(re.findall(r'^\| (R-\d+)',c,re.M))
for f in ['docs/review/29_CANONICAL_DESIGN_RECORD.md','docs/review/35_ALGORITHMS.md','docs/MASTER_PROMPT.md','README.md','docs/review/ETERNAL_REVIEW.md']:
    for x in sorted(set(re.findall(r'\b(R-\d+)\b',rd(f)))):
        if x not in items and not re.search(re.escape(x)+r'\b',c): say(f,'names',x,'which is not in the checklist')
# tests named in the register exist in the program
reg=d[d.index('### 1.19 The rules register'):]; reg=reg[:reg.index('\n---')]
code='\n'.join(rd(f) for f in rs)
fns=set(re.findall(r'fn (\w+)',code))
names=set()
for row in re.findall(r'^\| [LVXPCFRGTMS]\d+ \|.*$',reg,re.M): names|=set(re.findall(r'`([a-z]\w{12,})`',row.split('|')[-2]))
for n in sorted(names-fns): say('the register names a test that does not exist:',n)
# links between documents
for f in md:
    if f in old or f in ('LAUNCH_GUIDE.md','MODIFICATION_GUIDE.md'): continue   # not to be touched
    for t in re.findall(r'\]\((?!https?:|#|mailto:)([^)#\s]+)',rd(f)):
        if not os.path.exists(os.path.normpath(os.path.join(os.path.dirname(f),t))): say(f,'links to',t,'which is not there')
# words the design does not use any more, outside of places that say so
stale=r'both parts|two parts of a|cut network|split network|network is cut|after a cut|its own price|price per lane|each lane by its|account owes'
quiet=re.compile(r'never write|withdrawn|this said|wall of shame|the model\'s|replaces|called "|was the model|written on the morning|goes with R-181|\| \d+ \||there is no|there is one|no lane has|instead',re.I)
for f in ['README.md','WHITEPAPER.md','docs/MASTER_PROMPT.md','docs/review/29_CANONICAL_DESIGN_RECORD.md','docs/review/35_ALGORITHMS.md','docs/review/ETERNAL_REVIEW.md']+[f for f in md if f.startswith('docs/guides')]:
    for i,l in enumerate(rd(f).split('\n'),1):
        m=re.search(stale,l,re.I)
        if m and not quiet.search(l) and '⚠' not in l: say(f'{f}:{i}:',l[max(0,m.start()-70):m.end()+70])
# the chip stands in no tracked document
chip=subprocess.run(['git','grep','-n','-i','aevor chip\\|AEVOR_CHIP\\|laying_strands'],capture_output=True,text=True).stdout
new=[f for f in files if f and not subprocess.run(['git','ls-files','--error-unmatch',f],capture_output=True).returncode==0 and f.endswith('.md')]
for f in new:
    if re.search(r'aevor chip',rd(f),re.I): say(f,'speaks of the chip')
if chip: say('chip in tracked files:',chip[:300])
ign=subprocess.run(['git','check-ignore','notes/AEVOR_CHIP.md','notes/transcripts/2026-12-28.txt'],capture_output=True,text=True).stdout.split()
if len(ign)!=2: say('notes are not ignored',ign)
print(f'looked at: {len(md)} documents, {len(set(Ds))} rules, {len(Fs)} decisions, {len(names)} tests named in the register, {len(items)} items · wrong: {bad}')
