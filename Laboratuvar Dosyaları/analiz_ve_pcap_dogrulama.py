#!/usr/bin/env python3
"""
TCP Üçlü El Sıkışma Tek Yönlü SYN ve SYN-ACK Paket Kaybı Analiz Betiği (BİBTED Aşama 4)
Girdiler: sonuclar_ana_deney.csv, *.pcapng (11 senaryo)
Çıktılar: tablo3.csv ve pcap_eslesme.csv ve özet istatistik çıktıları
"""
import struct
import numpy as np
import pandas as pd
from scipy import stats

def parse_pcapng_tcp(filepath):
    with open(filepath, "rb") as f:
        data = f.read()
    pos, n = 0, len(data)
    if_tsresol, if_linktype = {}, {}
    iface_idx = 0
    pkts = []
    while pos + 8 <= n:
        block_type, block_len = struct.unpack("<II", data[pos:pos+8])
        if block_len < 12 or pos + block_len > n:
            break
        body = data[pos+8:pos+block_len-4]
        if block_type == 0x0A0D0D0A:
            iface_idx = 0
            if_tsresol, if_linktype = {}, {}
        elif block_type == 0x00000001:
            linktype = struct.unpack("<H", body[:2])[0]
            if_linktype[iface_idx] = linktype
            opt_pos = 8
            tsresol = 1e-6
            while opt_pos + 4 <= len(body):
                opt_code, opt_len = struct.unpack("<HH", body[opt_pos:opt_pos+4])
                if opt_code == 0:
                    break
                if opt_code == 9 and opt_len >= 1:
                    val = body[opt_pos+4]
                    tsresol = (2.0 ** (-(val & 0x7F))) if (val & 0x80) else (10.0 ** (-val))
                opt_pos += 4 + ((opt_len + 3) & ~3)
            if_tsresol[iface_idx] = tsresol
            iface_idx += 1
        elif block_type == 0x00000006:
            if_id, ts_hi, ts_lo, cap_len, _ = struct.unpack("<IIIII", body[:20])
            ts = ((ts_hi << 32) | ts_lo) * if_tsresol.get(if_id, 1e-6)
            pkt = body[20:20+cap_len]
            lt = if_linktype.get(if_id, 1)
            ip_off = 14 if (lt == 1 and len(pkt) >= 14 and struct.unpack("!H", pkt[12:14])[0] == 0x0800) else (
                     0 if lt == 101 else (16 if lt == 113 else (20 if lt == 276 else None)))
            if ip_off is not None and len(pkt) >= ip_off + 20:
                ihl = (pkt[ip_off] & 0x0F) * 4
                if pkt[ip_off + 9] == 6 and len(pkt) >= ip_off + ihl + 20:
                    sport, dport, seq, ack, _, flags = struct.unpack("!HHIIBB", pkt[ip_off+ihl:ip_off+ihl+14])
                    cport = sport if dport == 5001 else dport
                    pkts.append({"ts": ts, "sport": sport, "dport": dport, "cport": cport,
                                 "seq": seq, "acknum": ack, "syn": bool(flags & 0x02), "ack": bool(flags & 0x10)})
        pos += block_len
    return pd.DataFrame(pkts)

if __name__ == "__main__":
    from pathlib import Path
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    base=Path(__file__).resolve().parent.parent / "Deney Verileri"
    out=base/'yeniden_uretilen'; out.mkdir(exist_ok=True)
    df=pd.read_csv(base/'sonuclar_ana_deney.csv')
    order=['normal','syn_kontrol','synack_kontrol']+[f'{d}_kayip_{k}' for d in ['syn','synack'] for k in [1,5,10,25]]
    assert df.deneme_id.is_unique and len(df)==1100
    assert set(df.senaryo)==set(order) and df.groupby('senaryo').size().eq(100).all()
    assert df.durum.isin(['basarili','timeout']).all()
    assert df.loc[df.durum.eq('basarili'),'connect_ms'].notna().all()
    assert df.loc[df.durum.eq('timeout'),'connect_ms'].isna().all()
    rows=[]; pc=[]; missing=[]; arrays=[]; mapping=[]
    for k in order:
        g=df[df.senaryo==k]; a=g.loc[g.durum=='basarili','connect_ms'].dropna().to_numpy(); arrays.append(a)
        b=np.random.default_rng(42).choice(a,(5000,len(a)))
        ml,mh=np.percentile(b.mean(1),[2.5,97.5]); dl,dh=np.percentile(np.median(b,1),[2.5,97.5])
        rows.append(dict(senaryo=k,n=len(a),timeout=(g.durum=='timeout').sum(),mean=a.mean(),median=np.median(a),mean_lo=ml,mean_hi=mh,median_lo=dl,median_hi=dh,sd=a.std(ddof=1),minimum=a.min(),maximum=a.max(),p95=np.percentile(a,95)))
        q=parse_pcapng_tcp(base/'pcap_kayitlari'/(k+'.pcapng'))
        q=q[(q.sport==5001) | (q.dport==5001)].sort_values('ts')
        sy=q[q.syn & ~q.ack & q.dport.eq(5001)]; sa=q[q.syn & q.ack & q.sport.eq(5001)]
        sessions=sy.drop_duplicates(['cport','seq']).sort_values('ts').reset_index(drop=True)
        candidates=g[g.yerel_port.isin(sessions.cport)].sort_values('deneme_no').reset_index(drop=True)
        # No absolute CSV timestamp: require identical ordered port sequences, not port membership alone.
        if sessions.cport.tolist()!=candidates.yerel_port.tolist():
            raise ValueError(f'{k}: ambiguous ordered mapping; manual review required')
        assert candidates.deneme_id.is_unique
        assert not sessions.duplicated(['cport','seq']).any()
        for i,(r,c) in enumerate(zip(candidates.itertuples(),sessions.itertuples())):
            stop=float(sessions.iloc[i+1].ts) if i+1<len(sessions) else float(q.ts.max())+1e-6
            window=q[(q.ts>=c.ts)&(q.ts<stop)&q.cport.eq(c.cport)]
            replies=window[window.syn & window.ack & window.sport.eq(5001) & window.acknum.eq((int(c.seq)+1)%2**32)]
            final_ack=window[~window.syn & window.ack & window.dport.eq(5001) & window.seq.eq((int(c.seq)+1)%2**32) & window.acknum.isin([(int(x)+1)%2**32 for x in replies.seq])]
            mapping.append(dict(senaryo=k,deneme_id=r.deneme_id,deneme_no=r.deneme_no,yerel_port=c.cport,durum=r.durum,client_isn=c.seq,first_syn_epoch=c.ts,window_end_epoch=stop,synack_count=len(replies),server_isn=';'.join(map(str,replies.seq.unique())),final_ack_count=len(final_ack),connect_ms=r.connect_ms,observed_handshake_ms=(final_ack.ts.min()-c.ts)*1000 if len(final_ack) else np.nan,method='ordered_port_and_pcap_isn'))
        m=candidates; miss=g[~g.deneme_id.isin(m.deneme_id)]; missing.append(miss)
        ports=set(q.cport); first=len(sessions); sr=len(sy)-first; ar=len(sa)-sa.groupby(['cport','seq','acknum']).ngroups
        gaps=sy.sort_values('ts').groupby(['cport','seq']).ts.diff().dropna()*1000
        pc.append(dict(senaryo=k,tcp=len(q),matched=len(m),missing=len(miss),missing_timeout=(miss.durum=='timeout').sum(),foreign_ports=len(ports-set(g.yerel_port.dropna())),first_syn=first,syn_retx=sr,synack=len(sa),synack_retx=ar,retx_pct=100*(sr+ar)/(len(sy)+len(sa)),rto_median=gaps.median(),rto_min=gaps.min(),rto_max=gaps.max()))
    match=pd.DataFrame(mapping)
    assert match.deneme_id.is_unique
    match.to_csv(out/'pcap_eslesme.csv',index=False,float_format='%.9f')
    reused=match[match.duplicated(['senaryo','yerel_port'],False)]
    reused.to_csv(out/'tekrar_port_denetimi.csv',index=False,float_format='%.9f')
    t=pd.DataFrame(rows); t.to_csv(out/'tablo4.csv',index=False); pd.DataFrame(pc).to_csv(out/'tablo3.csv',index=False); pd.DataFrame(pc).to_csv(out/'tablo3_pcap_ozeti.csv',index=False); pd.concat(missing).to_csv(out/'eslesmeyen.csv',index=False)
    tests=[]
    for k in ['kontrol','kayip_1','kayip_5','kayip_10','kayip_25']:
        a=df.loc[df.senaryo.eq('syn_'+k)&df.durum.eq('basarili'),'connect_ms']; b=df.loc[df.senaryo.eq('synack_'+k)&df.durum.eq('basarili'),'connect_ms']; u,p=stats.mannwhitneyu(a,b,alternative='two-sided'); tests.append(dict(k=k,U=u,p=p,delta=2*u/(len(a)*len(b))-1))
    h=pd.DataFrame(tests); idx=np.argsort(h.p); h['holm']=0.; h.loc[idx,'holm']=np.minimum(1,np.maximum.accumulate(h.p.iloc[idx].to_numpy()*np.arange(5,0,-1))); h.to_csv(out/'tablo5.csv',index=False)
    # Feedback 3.1: sample OR, conditional exact CI; Newcombe-Wilson RD CI.
    from scipy.stats.contingency import odds_ratio
    from statsmodels.stats.proportion import confint_proportions_2indep
    counts = []
    for k in ['syn_kayip_25', 'synack_kayip_25']:
        g = df.loc[df.senaryo == k]
        assert len(g) == 100 and g.deneme_id.is_unique
        assert g.durum.isin(['basarili', 'timeout']).all()
        counts.append([int(g.durum.eq('timeout').sum()), int(g.durum.eq('basarili').sum())])
    odds, p = stats.fisher_exact(counts, alternative='two-sided')
    a, b = counts[0]; c, d = counts[1]
    ci = odds_ratio(counts, kind='conditional').confidence_interval(confidence_level=0.95)
    rd = a/(a+b)-c/(c+d)
    lo, hi = confint_proportions_2indep(a,a+b,c,c+d,method='newcomb',compare='diff',alpha=0.05)
    pd.DataFrame([dict(OR=odds,p=p,OR_lo=ci.low,OR_hi=ci.high,RD=rd,RD_lo=lo,RD_hi=hi,
                       SYN_timeout=a,SYN_n=a+b,SYNACK_timeout=c,SYNACK_n=c+d,
                       OR_method='sample cross-product',OR_CI_method='conditional exact',RD_CI_method='Newcombe-Wilson',confidence_level=0.95)]).to_csv(out/'tablo6.csv',index=False)

    # Figures: successful-only conditional latency; timeout uses all attempts.
    labels=['Normal','SYN kontrol','SYN-ACK kontrol']+[f'{d} %{k}' for d in ['SYN','SYN-ACK'] for k in [1,5,10,25]]
    totals=t.n+t.timeout
    rates=100*t.timeout/totals
    plt.rcParams.update({'font.size':10,'axes.spines.top':False,'axes.spines.right':False})
    fig,ax=plt.subplots(2,1,figsize=(12,7),sharex=True)
    ax[0].boxplot(arrays,showmeans=True); ax[0].set_yscale('symlog',linthresh=1)
    ax[0].set_ylabel('Bağlantı süresi (ms)'); ax[0].set_title('A. Başarılı bağlantılara koşullu dağılım (n=1.094)')
    ax[1].bar(range(1,12),rates); ax[1].set_ylabel('Timeout (%)'); ax[1].set_title('B. Tüm denemelerde timeout (N=1.100)')
    ax[1].set_ylim(0,6)
    for i,(v,n,N) in enumerate(zip(rates,t.timeout,totals),1): ax[1].text(i,v+.12,f'{n}/{N}',ha='center',fontsize=9)
    ax[1].set_xticks(range(1,12),labels,rotation=35,ha='right'); fig.tight_layout(); fig.savefig(out/'sekil2.png',dpi=300); plt.close(fig)
    fig,ax=plt.subplots(1,2,figsize=(12,5),sharey=True)
    for j,direction in enumerate(['syn','synack']):
        for k,a,n,label in zip(order,arrays,t.timeout,labels):
            if k=='normal' or k.startswith(direction+'_'):
                x=np.sort(a); ax[j].step(np.r_[x[0],x],np.r_[0,np.arange(1,len(a)+1)/len(a)],where='post',label=f'{label} (n={len(a)}, TO={n})')
        ax[j].set_xscale('symlog',linthresh=1); ax[j].set_xlabel('Bağlantı süresi (ms)'); ax[j].set_title(['SYN yönü','SYN-ACK yönü'][j]); ax[j].legend(fontsize=8,loc='lower right'); ax[j].set_ylim(0,1.03)
    ax[0].set_ylabel('Koşullu ECDF: P(T ≤ t | başarı)'); fig.suptitle('Yalnızca başarılı bağlantılar; timeout değerleri dahil değildir')
    fig.tight_layout(); fig.savefig(out/'sekil3.png',dpi=300); plt.close(fig)
    fig,ax=plt.subplots(1,2,figsize=(10,4.5))
    for direction in ['syn','synack']:
        z=t[t.senaryo.str.startswith(direction+'_')]; xx=[0,1,5,10,25]; label={'syn':'SYN','synack':'SYN-ACK'}[direction]
        ax[0].errorbar(xx,z['median'],yerr=[z['median']-z.median_lo,z.median_hi-z['median']],marker='o',label=label); ax[1].plot(xx,100*z.timeout/(z.n+z.timeout),marker='o',label=label)
    ax[0].set_ylabel('Başarıya koşullu medyan (ms)'); ax[0].set_title('A. Medyan ve %95 bootstrap GA'); ax[1].set_ylabel('Timeout (%)'); ax[1].set_title('B. Tüm denemeler')
    for a in ax: a.set_xlabel('Hedeflenen kayıp (%)'); a.legend(); a.set_xticks([0,1,5,10,25])
    fig.tight_layout(); fig.savefig(out/'sekil4.png',dpi=300); plt.close(fig)
    # Explicit audit of denominators and observed delay bands; not inferred loss counts.
    audit=df.groupby('senaryo').agg(toplam=('deneme_id','size'),basarili=('durum',lambda x:x.eq('basarili').sum()),timeout=('durum',lambda x:x.eq('timeout').sum()),hedef_kayip_yuzde=('hedef_kayip_yuzde','first'),hedef_gecikme_ms=('hedef_gecikme_ms','first')).reset_index()
    audit['timeout_yuzde']=100*audit.timeout/audit.toplam
    audit['gerceklesen_kayip_yuzde']=np.nan
    audit.to_csv(out/'deney_gecerlilik_ozeti.csv',index=False)
