"""Validators drop, split apart and come back. Compared:
 today  : everything needs more than 2/3 of all stake
 naive  : whoever is left drops the others and takes over their partitions
 live   : lanes go on by their checkers; only a change of the list / a move of a partition needs more than
          half of the PREVIOUS list, and more than half of the lane's checkers must have closed the old home
A partition with two different results at one position is a double spend."""
import random,sys
def run(rule,seed,n=12,steps=60,k=5):
    R=random.Random(seed); stake=[R.randint(1,9) for _ in range(n)]; W=lambda s:sum(stake[i] for i in s); ALL=set(range(n))
    draw=lambda l,p:frozenset(R.sample(sorted(l),min(k,len(l))))
    # a view: version, list, home of each partition (one per validator at first), checkers of each partition
    base=(0,frozenset(ALL),{p:p for p in range(n)},{p:draw(ALL,p) for p in range(n)})
    view={v:base for v in ALL}; closed={v:set() for v in ALL}   # closed: (partition, term) a checker signs no more
    term={p:0 for p in range(n)}; terms={v:dict(term) for v in ALL}
    log={}; double=0; worked=possible=0; done={v:{p:0 for p in range(n)} for v in ALL}; groups=[ALL]
    for s in range(steps):
        if R.random()<.35:
            up={v for v in ALL if R.random()>R.choice([0,.1,.3,.5])} or {0}
            cut=R.choice([1,1,2,3]); parts=[set() for _ in range(cut)]
            for v in up: R.choice(parts).add(v)
            groups=[g for g in parts if g]
        for g in groups:
            top=max(g,key=lambda v:view[v][0]); ver,lst,home,chk=view[top]
            tm=dict(terms[top]); pos={p:max(done[v][p] for v in g) for p in range(n)}
            for v in g: view[v]=(ver,lst,home,chk); terms[v]=dict(tm); done[v]=dict(pos)
            missing=lst-g; back=g-lst
            if rule=='today': ok=3*W(g)>2*W(ALL); movable=lambda p:False; lane=lambda p:ok and home[p] in g
            elif rule=='naive': ok=True; movable=lambda p:True; lane=lambda p:home[p] in g
            else:
                ok=2*W(lst&g)>W(lst); movable=lambda p:2*len(chk[p]&g)>len(chk[p])
                lane=lambda p:home[p] in g and 3*sum((p,tm[p]) not in closed[c] for c in chk[p]&g)>=2*len(chk[p])
            if rule!='today' and ok and (missing or back):
                new=frozenset(g); home=dict(home); chk=dict(chk)
                for p in range(n):
                    if home[p] in g: 
                        if rule=='live' and not movable(p): continue
                    elif not movable(p): continue
                    for c in chk[p]&g: closed[c].add((p,tm[p]))
                    if home[p] not in g: home[p]=R.choice(sorted(new))
                    tm[p]+=1; chk[p]=draw(new,p)
                for v in g: view[v]=(ver+1,new,home,chk); terms[v]=dict(tm)
            for p in range(n):
                possible+=1
                if lane(p):
                    at=pos[p]; res=(home[p],tm[p],s,min(g)); worked+=1
                    if log.setdefault((p,at),res)!=res: double+=1
                    for v in g: done[v][p]=at+1
    return double,worked/possible
N=int(sys.argv[1])
for rule in ('today','naive','live'):
    r=[run(rule,i) for i in range(N)]; print(f'{rule:6} networks with a double result: {sum(d>0 for d,_ in r):5} of {N}   partitions at work: {100*sum(w for _,w in r)/N:.0f}%')
