# Run: python3 docs/review/models/finality.py   (about half a minute)
# When is a checkpoint final (29 §1.8)? Validators confirm one checkpoint per height, go on without waiting, and may change
# to another branch. Messages are lost and delayed at random; the network is cut into parts that change.
# 'one':  final as soon as more than half (or half with the first) have confirmed it; everybody moves to the branch with more support.
# 'two':  a checkpoint names the confirmations of the one before, if it knows enough. Final once it and the next, which names them,
#         both have enough. Whoever has confirmed a checkpoint that names some, later confirms only on top of that one, or of one
#         that enough have confirmed since.
import random
def enough(v,n): return 2*len(v)>n or (2*len(v)==n and 0 in v)
def run(seed, rule, steps=160):
    r=random.Random(seed); n=r.choice([4,4,5,6,7])
    # a checkpoint: (parent, height, proposer, names) ; root is None
    par={}; hei={None:0}; names={None:True}; votes={}
    know=[dict() for _ in range(n)]      # node -> {cp: set of voters it knows}
    tip=[None]*n; voted=[0]*n; lock=[None]*n; final=[set() for _ in range(n)]
    parts=[0]*n; mail=[]; count=0
    def line(c):
        out=[]
        while c is not None: out.append(c); c=par[c]
        return out[::-1]
    def cert(k,c): return c is None or enough(know[k].get(c,()),n)
    for s in range(steps):
        if r.random()<.03: parts=[r.randrange(r.choice([1,2,3])) for _ in range(n)]
        if s>steps*0.8: parts=[0]*n
        k=r.randrange(n)
        for m in [m for m in mail if m[0]==k and (r.random()<.6)]:
            mail.remove(m)
            for c,v in m[1].items(): know[k].setdefault(c,set()).update(v)
        # which branch: the highest that enough have confirmed, then most support
        def sub(c): return [d for d in know[k] if c in line(d)]
        def worth(c):
            s=sub(c); return (max([hei[d] for d in s if cert(k,d)] or [0]), len(set().union(*[know[k][d] for d in s])), -c)
        def go():
            t=max([c for c in final[k]] , key=lambda c:hei[c], default=None)
            while True:
                kids=[c for c in know[k] if par[c]==t]
                if not kids: return t
                t=max(kids,key=worth)
        tip[k]=go()
        def may(c):
            if rule=='one' or lock[k] is None: return True
            l=line(c); return lock[k] in l or any(names[d] and par[d] is not None and hei[par[d]]>=hei[lock[k]] for d in l)
        c=tip[k]
        if c is not None and voted[k]<hei[c]:
            if may(c):
                voted[k]=hei[c]; know[k][c].add(k)
                if names[c] and par[c] is not None and (lock[k] is None or hei[par[c]]>hei[lock[k]]): lock[k]=par[c]
        elif r.random()<.4:
            count+=1; par[count]=c; hei[count]=hei[c]+1; names[count]=cert(k,c); know[k][count]=set()
        for c in list(know[k]):
            if not cert(k,c): continue
            if rule=='one': final[k].update(line(c))
            elif names[c] and par[c] is not None: final[k].update(line(par[c]))
        for o in range(n):
            if o!=k and parts[o]==parts[k] and r.random()<.7: mail.append((o,{c:set(v) for c,v in know[k].items()}))
        mail=mail[-30:]
    by={}
    for f in final:
        for c in f: by.setdefault(hei[c],set()).add(c)
    return any(len(v)>1 for v in by.values()), max([hei[c] for f in final for c in f] or [0])
if __name__=='__main__':
    from multiprocessing import Pool
    T=2000
    with Pool() as pool:
        for rule in ('one','two'):
            out=pool.starmap(run,[(s,rule) for s in range(T)],chunksize=5)
            print(f"{rule:4} networks with two different final checkpoints for one height: {sum(b for b,_ in out)} of {T}; final height on average {sum(h for _,h in out)/T:.0f}",flush=True)
