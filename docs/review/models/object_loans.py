# Run: python3 docs/review/models/object_loans.py   (a few seconds)
# Model of lending objects between homes (29 §1.5). Each home has a chain of lanes; an object is always in exactly one place.
# 'named':  what comes from another lane counts for a home only once its own chain has named that lane.
# 'seen':   a node lets a home use an object as soon as the node itself has seen it handed over.
import random
def run(seed, rule, V=5, L=14, N=6, OBJ=8):
    r=random.Random(seed); lanes={}; pos=[0]*V; view=[[0]*V for _ in range(V)]
    has=[{x for x in range(OBJ) if x%V==h} for h in range(V)]; val={}
    known=[{x:0 for x in has[h]} for h in range(V)]
    order=[h for h in range(V) for _ in range(L)]; r.shuffle(order)
    for h in order:
        deps=[]; pos[h]+=1
        for o in range(V):
            if o==h: continue
            new=r.randint(view[h][o],pos[o])
            for q in range(view[h][o]+1,new+1):
                deps.append((o,q))
                for x,to,v in lanes[(o,q)]['give']:
                    if to==h: has[h].add(x); known[h][x]=v
            view[h][o]=new
        write,give=[],[]
        for x in list(has[h]):
            if r.random()<.5: known[h][x]=(known[h][x]*7+h+pos[h])%99991; write.append((x,known[h][x]))
            if r.random()<.3: give.append((x,r.choice([o for o in range(V) if o!=h]),known[h][x])); has[h].discard(x)
        if r.random()<.12:   # cheat: writes an object handed to it by a lane it does not name, or not its own at all
            write.append((r.randrange(OBJ),12345))
        lanes[(h,pos[h])]=dict(deps=deps,write=write,give=give)
    out=set()
    for n in range(N):
        rn=random.Random(seed*991+n); wait=list(lanes); rn.shuffle(wait)
        holder={x:('at',x%V) for x in range(OBJ)}; value={x:0 for x in range(OBJ)}; cur=[0]*V; done=set(); dead=set(); moved=True
        while moved:
            moved=False
            for k in list(wait):
                h,p=k; l=lanes[k]
                if h in dead: wait.remove(k); continue
                if p!=cur[h]+1 or any(d not in done for d in l['deps']): continue
                wait.remove(k); moved=True
                hold=dict(holder)
                for d in l['deps']:
                    for x,to,_ in lanes[d]['give']:
                        if to==h and hold[x]==('way',d): hold[x]=('at',h)
                def mine(x):
                    s=hold[x]
                    if s==('at',h): return True
                    return rule=='seen' and s[0]=='way' and any(g[0]==x and g[1]==h for g in lanes[s[1]]['give'])
                if not all(mine(x) for x,_ in l['write']): dead.add(h); continue
                for x,v in l['write']: value[x]=v; hold[x]=('at',h)
                for x,to,_ in l['give']: hold[x]=('way',k)
                holder=hold; cur[h]=p; done.add(k)
        out.add((tuple(sorted(value.items())),tuple(cur)))
    return len(out)>1
for rule in ('named','seen'):
    T=3000; print(f"{rule:6} networks where nodes ended up different: {sum(run(s,rule) for s in range(T))} of {T}")
