
import pandas as pd
import seaborn as sns
import matplotlib.pyplot as plt


sns.set_context("paper",font_scale=1.0)
#sns.set_theme(rc={'figure.figsize':(4,6)})
#plt.figure(figsize=(6,5))

df = pd.read_csv("graph_manip.csv")

ylabels = [
    "Keyholder initialization time (s)",
    "Row encryption time (s)",
    "Row decryption time (s)",
    "Matrix reconstruction time (s)"
]

for i,data in enumerate(["init","encryption","decryption","reconstruction"]):
    # generate different graphs
    sub = df[["participants","threshold",data]]
    #sub.set_index("participants").groupby("threshold")[data].plot()
    p = sns.lineplot(data=sub,x='participants',y=data,hue='threshold')
    p.set_ylabel(ylabels[i])
    p.set_xlabel("Number of participants")
    p.set_xscale('log')
    if data == 'reconstruction':
        p.set_yscale('log')
    plt.tight_layout()
    plt.savefig(f"{data}.pgf")
    plt.show()

df2 = pd.read_csv('data_numinput.csv')

for i,data in enumerate(["init","encryption","decryption","reconstruction"]):    # generate different graphs
    sub = df2[["coordinates","threshold",data]]
    p = sns.lineplot(data=sub,x='coordinates',y=data,hue='threshold')
    p.set_ylabel(ylabels[i])
    p.set_xlabel("Number of inputs")
    # p.set_xscale('log')
    # if data == 'reconstruction':
    #     p.set_yscale('log')
    plt.tight_layout()
    plt.savefig(f"input_{data}.pgf")
    plt.show()