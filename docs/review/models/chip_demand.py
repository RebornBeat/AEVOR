"""A scenario, not a forecast: what a network secured by TEE hardware would buy, if it earned as much
as named below. Income of Bitcoin's miners and value of Sui are sourced; everything marked "assumed" is
an assumption. Used in `WHITEPAPER` 9.7."""
import random
R=random.Random(1); N=100_000
BTC=17.2e9            # what Bitcoin miners earned in 2025 (The Block, projection)
SUI=2.765e9           # Sui market value, December 2026 (DefiLlama)
stages={"just past Sui (income 3 to 6% of twice Sui's value)":lambda:2*SUI*R.uniform(.03,.06),
        "a tenth of Bitcoin's income":lambda:BTC*R.uniform(.08,.12),
        "right behind Bitcoin (half its income)":lambda:BTC*R.uniform(.4,.6)}
def p(v,q): return sorted(v)[int(q*len(v))]
for name,income in stages.items():
    spend=[];chips=[];money=[];servers=[]
    for _ in range(N):
        s=income()*R.uniform(.15,.35)        # part of income that goes into machines (assumed)
        price=R.uniform(10e3,30e3)           # one TEE server (assumed)
        life=R.uniform(3,5)                  # years in use (assumed)
        run=s/price*life
        spend.append(s);servers.append(run);chips.append(run*R.choice([1,2]));money.append(s*R.uniform(.35,.6)) # processor part (assumed)
    f=lambda v,d,u:f"{p(v,.5)/d:,.0f}{u} ({p(v,.1)/d:,.0f} to {p(v,.9)/d:,.0f})"
    print(name);print("  machines running  ",f(servers,1e3,"k"));print("  processors in them",f(chips,1e3,"k"));print("  hardware a year   ",f(spend,1e6," M$"));print("  to processor makers a year",f(money,1e6," M$"));print("  over 10 years, everything unchanged",f([10*m for m in money],1e9," B$"))
