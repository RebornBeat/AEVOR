# Run: python3 docs/review/models/lending_order.py   (a few seconds)
# Calls that need objects in several partitions (29 §1.5). A call runs at its lowest partition. The others lend first.
# 'rising':  the others lend from low to high, and the lowest partition is taken last.
# 'falling': partitions are taken from the highest down to the lowest, where the call runs at once.
import random
def run(seed, order, P=6, CALLS=30):
    r=random.Random(seed); queues={p:[] for p in range(P)}; lent={}; done=0; made=[]
    for c in range(CALLS):
        parts=sorted(r.sample(range(P), r.randint(1,4)))
        way=parts[::-1] if order=='falling' else parts[1:]+parts[:1]
        made.append((r.randrange(20), c, way))
    for step in range(400):
        for (at,c,way) in made:
            if at==step: queues[way[0]].append((c,way,0))
        arriving=[]; moved=False
        for p in range(P):
            blocked=False; stay=[]
            for (c,way,i) in queues[p]:
                # one object for each partition: the hardest case
                if blocked or p in lent: blocked=True; stay.append((c,way,i)); continue
                moved=True
                if i==len(way)-1:
                    done+=1
                    for q in [q for q,who in lent.items() if who==c]: del lent[q]
                else: lent[p]=c; arriving.append((way[i+1],(c,way,i+1)))
            queues[p]=stay
        for q,call in arriving: queues[q].append(call)
        if done==CALLS: return step
        if step>20 and not moved: return None
    return None
for order in ('rising','falling'):
    T=3000; ends=[run(s,order) for s in range(T)]; ok=[e for e in ends if e is not None]
    print(f"{order:8} networks that stood still for ever: {T-len(ok)} of {T}; the others were done after {sum(ok)/max(1,len(ok)):.0f} steps")
