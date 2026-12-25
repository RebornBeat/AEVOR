import os
"""As live_list.py, without splits: validators drop and stay away."""
src=open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'live_list.py')).read().split('N=int(')[0]
a="        if R.random()<.35:"; i=src.index(a); j=src.index("        for g in groups:\n            top")
def variant(body): 
    ns={}; exec(src[:i]+body+src[j:],ns); return ns['run']
gradual="        if s%4==3 and len(groups[0])>1: groups=[groups[0]-{R.choice(sorted(groups[0]))}]\n"
third="        if s==5: L=sorted(ALL,key=lambda v:R.random()); groups=[set(L[5:])]\n"
most="        if s==5: L=sorted(ALL,key=lambda v:R.random()); groups=[set(L[8:])]\n"
for name,body in (('one after another, 12 down to 1',gradual),('5 of 12 at the same moment, for good',third),('8 of 12 at the same moment, for good',most)):
    f=variant(body)
    for rule in ('today','live'):
        r=[f(rule,x) for x in range(300)]; print(f'{name:38} {rule:6} double {sum(d>0 for d,_ in r)}  partitions at work {100*sum(w for _,w in r)/300:.0f}%')
