# Run: python3 docs/review/models/lane_order.py   (about 15 seconds)
# Model of 29 §1.5: V homes, each with a chain of lanes. Honest and cheating producers. Nodes receive lanes in random order,
# apply a lane when its own predecessor and every lane it names are applied, and judge it only by deterministic data.
import random, sys
def run(seed, rule, V=5, L=12, N=6):
    r=random.Random(seed)
    acc=[(h,i) for h in range(V) for i in range(3)]
    lanes={}                       # (home,pos)-> lane
    view={h:{} for h in range(V)}  # producer's knowledge: pos of each other home seen
    bal={a:100 for a in acc}       # producer-side: what home h may spend (own changes + named credits)
    obj={h:0 for h in range(V)}    # one object per home, value
    ver={h:0 for h in range(V)}
    hist={(h,0):0 for h in range(V)}
    # build in random interleaving; producer h knows lanes up to a random point
    order=[h for h in range(V) for _ in range(L)]; r.shuffle(order)
    pos={h:0 for h in range(V)}; named={h:set() for h in range(V)}
    for h in order:
        pos[h]+=1; deps=[]
        # learn some new lanes from others
        for o in range(V):
            if o==h: continue
            seen=view[h].get(o,0); new=r.randint(seen,pos[o]-(1 if False else 0)) if pos[o]>=seen else seen
            for q in range(seen+1,new+1):
                deps.append((o,q)); named[h].add((o,q))
                for (to,amt) in lanes[(o,q)]['credit']:
                    if to[0]==h: bal[to]+=amt
            view[h][o]=new
        debit,credit=[],[]
        for _ in range(3):
            a=(h,r.randrange(3)); amt=r.randint(1,60); to=r.choice(acc)
            cheat = r.random()<0.15          # overspends, relying on a credit it does not name
            if bal[a]>=amt or cheat:
                debit.append((a,amt)); credit.append((to,amt)); bal[a]-=amt
                if to[0]==h: pass
        # credits to accounts of this same home count at once
        for (to,amt) in credit:
            if to[0]==h: bal[to]+=amt
        o=r.choice([x for x in range(V) if x!=h])         # read another home's object at a certified, seen position
        rv=(o,view[h].get(o,0)); val=hist.get(rv,0)
        obj[h]=(obj[h]*3+val+pos[h])%1000003; hist[(h,pos[h])]=obj[h]
        lanes[(h,pos[h])]=dict(debit=debit,credit=credit,deps=deps,read=rv,val=val,write=obj[h])
    results=set()
    for n in range(N):
        rn=random.Random(seed*1000+n); arr=list(lanes); rn.shuffle(arr)
        done={}; b={a:100 for a in acc}; spend={a:100 for a in acc}; o={h:0 for h in range(V)}; cur={h:0 for h in range(V)}
        dead=set(); wait=arr[:]
        moved=True
        while moved:
            moved=False
            for k in list(wait):
                h,p=k; l=lanes[k]
                if h in dead: wait.remove(k); continue   # a lane naming a refused lane just never applies
                if p!=cur[h]+1 or any(d not in done for d in l['deps']): continue
                wait.remove(k); moved=True; ok=True
                if rule=='refuse_stale' and cur[l['read'][0]]!=l['read'][1]: ok=False
                s=dict(spend) if rule!='real_balance' else dict(b)
                if rule!='real_balance':
                    for d in l['deps']:
                        for (to,amt) in lanes[d]['credit']:
                            if to[0]==h: s[to]+=amt
                for (a,amt) in l['debit']:
                    if a[0]!=h: ok=False
                    s[a]-=amt
                for (to,amt) in l['credit']:
                    if to[0]==h: s[to]+=amt
                if any(v<0 for a,v in s.items() if a[0]==h): ok=False
                if not ok: dead.add(h); continue
                if rule!='real_balance': spend=s
                for (a,amt) in l['debit']: b[a]-=amt
                for (to,amt) in l['credit']: b[to]+=amt
                o[h]=l['write']; cur[h]=p; done[k]=1
        results.add((tuple(sorted(b.items())),tuple(sorted(o.items())),tuple(sorted(cur.items()))))
        if rule=='design':
            assert sum(b.values())==100*len(acc); assert all(v>=0 for v in b.values())
    return len(results)>1
for rule in ('design','real_balance','refuse_stale'):
    T=1500; bad=sum(run(s,rule) for s in range(T)); print(f"{rule:13} networks where nodes ended up different: {bad} of {T}")
