import csv
import math
import os
import random
import statistics

import matplotlib.pyplot as plt
import matplotlib.ticker as ticker
from matplotlib.patches import Patch

CSV_DOSYASI = "sonuclar_ana_deney.csv"
SEED = 42
BOOTSTRAP_TEKRAR = 2000

SENARYO_SIRASI = [
    "normal",
    "syn_kontrol",
    "synack_kontrol",
    "syn_kayip_1",
    "syn_kayip_5",
    "syn_kayip_10",
    "syn_kayip_25",
    "synack_kayip_1",
    "synack_kayip_5",
    "synack_kayip_10",
    "synack_kayip_25",
]

SENARYO_ETIKET = {
    "normal": "Normal\n(0ms, %0)",
    "syn_kontrol": "SYN Kontrol\n(40ms, %0)",
    "synack_kontrol": "SYN-ACK Kontrol\n(40ms, %0)",
    "syn_kayip_1": "SYN %1",
    "syn_kayip_5": "SYN %5",
    "syn_kayip_10": "SYN %10",
    "syn_kayip_25": "SYN %25",
    "synack_kayip_1": "SYN-ACK %1",
    "synack_kayip_5": "SYN-ACK %5",
    "synack_kayip_10": "SYN-ACK %10",
    "synack_kayip_25": "SYN-ACK %25",
}


def veriyi_yukle(dosya_yolu):
    kayitlar = []
    with open(dosya_yolu, "r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            connect_val = None
            if row.get("connect_ms", "") != "":
                try:
                    connect_val = float(row["connect_ms"])
                except ValueError:
                    connect_val = None
            timeout_sec = 3.0
            if row.get("timeout_sec", "") != "":
                try:
                    timeout_sec = float(row["timeout_sec"])
                except ValueError:
                    timeout_sec = 3.0
            kayitlar.append({
                "senaryo": row["senaryo"],
                "deneme_no": int(row["deneme_no"]) if row.get("deneme_no", "").isdigit() else 0,
                "yon": row.get("yon", ""),
                "gecikme_ms": int(float(row["hedef_gecikme_ms"])) if row.get("hedef_gecikme_ms", "") != "" else 0,
                "kayip_yuzde": int(float(row["hedef_kayip_yuzde"])) if row.get("hedef_kayip_yuzde", "") != "" else 0,
                "connect_ms": connect_val,
                "timeout_sec": timeout_sec,
                "durum": row.get("durum", ""),
            })
    return kayitlar


def percentile(sorted_vals, p):
    if not sorted_vals:
        return float("nan")
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    k = (len(sorted_vals) - 1) * (p / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return sorted_vals[int(k)]
    return sorted_vals[f] * (c - k) + sorted_vals[c] * (k - f)


def bootstrap_ci(vals, stat_fn, n_boot=BOOTSTRAP_TEKRAR, seed=SEED):
    if not vals:
        return float("nan"), float("nan")
    rng = random.Random(seed)
    n = len(vals)
    stats_list = []
    for _ in range(n_boot):
        sample = [vals[rng.randrange(n)] for _ in range(n)]
        stats_list.append(stat_fn(sample))
    stats_list.sort()
    return percentile(stats_list, 2.5), percentile(stats_list, 97.5)


def mann_whitney_two_sided(x, y):
    nx, ny = len(x), len(y)
    if nx == 0 or ny == 0:
        return float("nan"), float("nan")
    # Rank pooling with average ranks for ties
    combined = [(val, 0) for val in x] + [(val, 1) for val in y]
    combined.sort(key=lambda t: t[0])
    ranks = [0.0] * len(combined)
    i = 0
    while i < len(combined):
        j = i
        while j + 1 < len(combined) and combined[j + 1][0] == combined[i][0]:
            j += 1
        avg_rank = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            ranks[k] = avg_rank
        i = j + 1

    r1 = sum(ranks[idx] for idx, (_, grp) in enumerate(combined) if grp == 0)
    u1 = r1 - nx * (nx + 1) / 2.0
    u2 = nx * ny - u1
    u_min = min(u1, u2)

    # Tie correction for variance
    tie_counts = {}
    for val, _ in combined:
        tie_counts[val] = tie_counts.get(val, 0) + 1
    tie_term = sum(t * (t ** 3 - t) for t in tie_counts.values())
    n_tot = nx + ny
    mean_u = nx * ny / 2.0
    var_u = (nx * ny / 12.0) * ((n_tot + 1.0) - tie_term / (n_tot * (n_tot - 1.0)))
    if var_u <= 0:
        return float(u_min), 1.0
    z = (u_min - mean_u) / math.sqrt(var_u)
    p_val = math.erfc(abs(z) / math.sqrt(2.0))
    return float(u_min), float(min(1.0, max(0.0, p_val)))


def cliffs_delta(x, y):
    if not x or not y:
        return float("nan")
    gt = 0
    lt = 0
    for xv in x:
        for yv in y:
            if xv > yv:
                gt += 1
            elif xv < yv:
                lt += 1
    return (gt - lt) / (len(x) * len(y))


def holm_adjust(pvals):
    m = len(pvals)
    indexed = sorted(enumerate(pvals), key=lambda t: t[1])
    adjusted = [0.0] * m
    prev = 0.0
    for rank, (orig_idx, p) in enumerate(indexed):
        val = (m - rank) * p
        prev = max(prev, min(1.0, val))
        adjusted[orig_idx] = prev
    return adjusted


def ozet_tablolari_uret(kayitlar):
    ozet = {}
    desc_rows = []
    for sc in SENARYO_SIRASI:
        sub = [r for r in kayitlar if r["senaryo"] == sc]
        ok_vals = sorted([
            r["connect_ms"] for r in sub
            if r["durum"] == "basarili" and r["connect_ms"] is not None
        ])
        n_tot = len(sub)
        n_ok = len(ok_vals)
        n_to = sum(1 for r in sub if r["durum"] == "timeout")
        n_err = sum(1 for r in sub if r["durum"] == "hata")

        ort = statistics.mean(ok_vals) if ok_vals else float("nan")
        med = statistics.median(ok_vals) if ok_vals else float("nan")
        std = statistics.stdev(ok_vals) if len(ok_vals) > 1 else 0.0
        mn = min(ok_vals) if ok_vals else float("nan")
        mx = max(ok_vals) if ok_vals else float("nan")
        p95 = percentile(ok_vals, 95)

        ort_lo, ort_hi = bootstrap_ci(ok_vals, statistics.mean, seed=SEED + len(desc_rows))
        med_lo, med_hi = bootstrap_ci(ok_vals, statistics.median, seed=SEED + 100 + len(desc_rows))

        row_dict = {
            "senaryo": sc,
            "yon": sub[0]["yon"] if sub else "",
            "gecikme_ms": sub[0]["gecikme_ms"] if sub else 0,
            "kayip_yuzde": sub[0]["kayip_yuzde"] if sub else 0,
            "toplam_deneme": n_tot,
            "basarili_n": n_ok,
            "timeout_n": n_to,
            "hata_n": n_err,
            "basari_orani_yuzde": round(100.0 * n_ok / n_tot, 2) if n_tot else 0.0,
            "timeout_orani_yuzde": round(100.0 * n_to / n_tot, 2) if n_tot else 0.0,
            "ort_ms": round(ort, 4),
            "ort_boot95_alt": round(ort_lo, 4),
            "ort_boot95_ust": round(ort_hi, 4),
            "medyan_ms": round(med, 4),
            "medyan_boot95_alt": round(med_lo, 4),
            "medyan_boot95_ust": round(med_hi, 4),
            "std_ms": round(std, 4),
            "min_ms": round(mn, 4),
            "max_ms": round(mx, 4),
            "p95_ms": round(p95, 4),
        }
        ozet[sc] = row_dict
        desc_rows.append(row_dict)

    with open("tablo1_betimsel_istatistikler.csv", "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=list(desc_rows[0].keys()))
        writer.writeheader()
        writer.writerows(desc_rows)

    comp_rows = []
    raw_ps = []
    for p in [0, 1, 5, 10, 25]:
        sc_syn = "syn_kontrol" if p == 0 else f"syn_kayip_{p}"
        sc_sa = "synack_kontrol" if p == 0 else f"synack_kayip_{p}"
        x = [
            r["connect_ms"] for r in kayitlar
            if r["senaryo"] == sc_syn and r["durum"] == "basarili" and r["connect_ms"] is not None
        ]
        y = [
            r["connect_ms"] for r in kayitlar
            if r["senaryo"] == sc_sa and r["durum"] == "basarili" and r["connect_ms"] is not None
        ]
        u_val, p_val = mann_whitney_two_sided(x, y)
        cd = cliffs_delta(x, y)
        raw_ps.append(p_val)
        comp_rows.append({
            "kayip_yuzde": p,
            "n_syn": len(x),
            "n_synack": len(y),
            "medyan_syn_ms": round(statistics.median(x), 4),
            "medyan_synack_ms": round(statistics.median(y), 4),
            "mann_whitney_U": round(u_val, 2),
            "p_ham": round(p_val, 6),
            "cliffs_delta": round(cd, 4),
        })

    adj_ps = holm_adjust(raw_ps)
    for idx, p_adj in enumerate(adj_ps):
        comp_rows[idx]["p_holm"] = round(p_adj, 6)

    with open("tablo2_hipotez_testleri.csv", "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=list(comp_rows[0].keys()))
        writer.writeheader()
        writer.writerows(comp_rows)

    return ozet


def grafikleri_ciz(kayitlar, ozet):
    # 1. Boxplot + Ayri Timeout Paneli
    fig, (ax_box, ax_to) = plt.subplots(
        2, 1, figsize=(13, 8.2), gridspec_kw={"height_ratios": [3.4, 1.1]}, sharex=True
    )
    box_data = []
    colors = []
    for sc in SENARYO_SIRASI:
        vals = [
            r["connect_ms"] for r in kayitlar
            if r["senaryo"] == sc and r["durum"] == "basarili" and r["connect_ms"] is not None
        ]
        box_data.append(vals)
        if sc == "normal":
            colors.append("#64748B")
        elif sc.startswith("syn_"):
            colors.append("#2563EB")
        else:
            colors.append("#D97706")

    bp = ax_box.boxplot(
        box_data,
        patch_artist=True,
        widths=0.55,
        showfliers=True,
        flierprops=dict(marker="o", markersize=4, alpha=0.55, markeredgecolor="none"),
        medianprops=dict(color="#111827", linewidth=2.0),
    )
    for patch, flier, c in zip(bp["boxes"], bp["fliers"], colors):
        patch.set_facecolor(c)
        patch.set_alpha(0.75)
        flier.set_markerfacecolor(c)

    means = [statistics.mean(d) for d in box_data]
    ax_box.scatter(range(1, len(SENARYO_SIRASI) + 1), means, color="#DC2626", marker="D", s=28, zorder=5, label="Ortalama")

    ax_box.set_yscale("symlog", linthresh=50)
    ax_box.set_ylim(-0.05, 3200)
    ax_box.yaxis.set_major_formatter(ticker.ScalarFormatter())
    ax_box.set_yticks([0, 10, 40, 100, 300, 1000, 2500])
    ax_box.grid(axis="y", linestyle="--", alpha=0.45)
    ax_box.set_ylabel("connect_ms (ms, symlog)")
    ax_box.set_title("TCP El Sikisma Baglanti Sureleri ve Timeout Oranlari")
    ax_box.legend(
        handles=[
            Patch(facecolor="#64748B", alpha=0.75, label="Normal"),
            Patch(facecolor="#2563EB", alpha=0.75, label="SYN"),
            Patch(facecolor="#D97706", alpha=0.75, label="SYN-ACK"),
            plt.Line2D([0], [0], color="#111827", lw=2, label="Medyan"),
            plt.Line2D([0], [0], marker="D", color="w", markerfacecolor="#DC2626", markersize=6, label="Ortalama"),
        ],
        loc="upper left",
        fontsize=9,
    )

    to_rates = [ozet[sc]["timeout_orani_yuzde"] for sc in SENARYO_SIRASI]
    to_counts = [ozet[sc]["timeout_n"] for sc in SENARYO_SIRASI]
    bars = ax_to.bar(range(1, len(SENARYO_SIRASI) + 1), to_rates, color="#EF4444", alpha=0.85, width=0.5)
    for bar, cnt, rate in zip(bars, to_counts, to_rates):
        ax_to.text(
            bar.get_x() + bar.get_width() / 2.0,
            rate + 0.3,
            f"%{rate:.0f} ({cnt})" if cnt > 0 else "%0",
            ha="center",
            va="bottom",
            fontsize=8.5,
        )
    ax_to.set_ylim(0, 7.2)
    ax_to.grid(axis="y", linestyle="--", alpha=0.45)
    ax_to.set_ylabel("Timeout (%)")
    ax_to.set_xticks(range(1, len(SENARYO_SIRASI) + 1))
    ax_to.set_xticklabels([SENARYO_ETIKET[sc] for sc in SENARYO_SIRASI], fontsize=9)
    plt.tight_layout()
    plt.savefig("grafik1_boxplot_ve_timeout.png", dpi=300)
    plt.close()

    # 2. ECDF (Tum denemeler; timeout 3000 ms sinirinda sansurlu)
    fig, axes = plt.subplots(1, 2, figsize=(13.5, 5.4), sharey=True)
    palette = {0: "#10B981", 1: "#3B82F6", 5: "#8B5CF6", 10: "#F59E0B", 25: "#EF4444"}
    norm_vals = sorted([
        r["connect_ms"] for r in kayitlar
        if r["senaryo"] == "normal" and r["durum"] == "basarili" and r["connect_ms"] is not None
    ])
    y_norm = [(i + 1) / len(norm_vals) for i in range(len(norm_vals))]

    for ax, prefix, baslik in [
        (axes[0], "syn", "SYN Paket Kaybi (40 ms)"),
        (axes[1], "synack", "SYN-ACK Paket Kaybi (40 ms)"),
    ]:
        ax.step(norm_vals, y_norm, where="post", color="#64748B", linestyle=":", linewidth=1.8, label="Normal (0ms, %0)")
        for p in [0, 1, 5, 10, 25]:
            sc = f"{prefix}_kontrol" if p == 0 else f"{prefix}_kayip_{p}"
            sub = [r for r in kayitlar if r["senaryo"] == sc]
            vals = sorted([
                r["connect_ms"] if (r["durum"] == "basarili" and r["connect_ms"] is not None) else (r["timeout_sec"] * 1000.0)
                for r in sub
            ])
            y = [(i + 1) / len(vals) for i in range(len(vals))]
            lbl = "Kontrol (%0)" if p == 0 else f"%{p} Kayip"
            ax.step(vals, y, where="post", color=palette[p], linewidth=2.0, label=lbl)
        ax.axvline(3000, color="#991B1B", linestyle="--", linewidth=1.2, label="Timeout (3000 ms)")
        ax.set_xscale("symlog", linthresh=50)
        ax.set_xlim(-0.02, 3600)
        ax.xaxis.set_major_formatter(ticker.ScalarFormatter())
        ax.set_xticks([0, 10, 40, 100, 300, 1000, 3000])
        ax.grid(True, linestyle="--", alpha=0.45)
        ax.set_xlabel("Baglanti Suresi (ms)")
        ax.set_title(baslik)
        ax.legend(loc="lower right", fontsize=8.5)

    axes[0].set_ylabel("ECDF")
    plt.tight_layout()
    plt.savefig("grafik2_ecdf_dagilimi.png", dpi=300)
    plt.close()

    # 3. Kayip Oranina Gore Medyan Gecikme ve Ayri Timeout Grafigi
    fig, (ax_med, ax_bar) = plt.subplots(1, 2, figsize=(13.2, 5.2))
    loss_levels = [0, 1, 5, 10, 25]
    x_pos = list(range(len(loss_levels)))

    syn_meds = [ozet["syn_kontrol" if p == 0 else f"syn_kayip_{p}"]["medyan_ms"] for p in loss_levels]
    synack_meds = [ozet["synack_kontrol" if p == 0 else f"synack_kayip_{p}"]["medyan_ms"] for p in loss_levels]
    syn_tos = [ozet["syn_kontrol" if p == 0 else f"syn_kayip_{p}"]["timeout_orani_yuzde"] for p in loss_levels]
    synack_tos = [ozet["synack_kontrol" if p == 0 else f"synack_kayip_{p}"]["timeout_orani_yuzde"] for p in loss_levels]

    ax_med.plot([x - 0.05 for x in x_pos], syn_meds, "-o", color="#2563EB", label="SYN Medyan")
    ax_med.plot([x + 0.05 for x in x_pos], synack_meds, "-s", color="#D97706", label="SYN-ACK Medyan")
    ax_med.axhline(40.0, color="#64748B", linestyle="--", linewidth=1.2, label="40 ms Gecikme")
    ax_med.set_ylim(40.15, 40.65)
    ax_med.set_xticks(x_pos)
    ax_med.set_xticklabels([f"%{p}" for p in loss_levels])
    ax_med.set_xlabel("Kayip Orani (%)")
    ax_med.set_ylabel("Medyan connect_ms (ms)")
    ax_med.set_title("Kayip Oranina Gore Medyan Gecikme")
    ax_med.grid(True, linestyle="--", alpha=0.45)
    ax_med.legend(loc="upper left", fontsize=9)

    w = 0.34
    b1 = ax_bar.bar([x - w / 2 for x in x_pos], syn_tos, width=w, color="#2563EB", alpha=0.85, label="SYN Timeout (%)")
    b2 = ax_bar.bar([x + w / 2 for x in x_pos], synack_tos, width=w, color="#D97706", alpha=0.85, label="SYN-ACK Timeout (%)")
    for b in list(b1) + list(b2):
        h = b.get_height()
        ax_bar.text(b.get_x() + b.get_width() / 2, h + 0.15, f"%{h:.0f}", ha="center", va="bottom", fontsize=9)
    ax_bar.set_ylim(0, 6.5)
    ax_bar.set_xticks(x_pos)
    ax_bar.set_xticklabels([f"%{p}" for p in loss_levels])
    ax_bar.set_xlabel("Kayip Orani (%)")
    ax_bar.set_ylabel("Timeout Orani (%)")
    ax_bar.set_title("Kayip Oranina Gore Timeout Oranlari")
    ax_bar.grid(axis="y", linestyle="--", alpha=0.45)
    ax_bar.legend(loc="upper left", fontsize=9)

    plt.tight_layout()
    plt.savefig("grafik3_medyan_ve_timeout_egilimi.png", dpi=300)
    plt.close()


def main():
    if not os.path.exists(CSV_DOSYASI):
        print(f"Hata: {CSV_DOSYASI} bulunamadi.")
        return
    kayitlar = veriyi_yukle(CSV_DOSYASI)
    ozet = ozet_tablolari_uret(kayitlar)
    grafikleri_ciz(kayitlar, ozet)
    print("Tablolar ve grafikler olusturuldu:")
    print("- tablo1_betimsel_istatistikler.csv")
    print("- tablo2_hipotez_testleri.csv")
    print("- grafik1_boxplot_ve_timeout.png")
    print("- grafik2_ecdf_dagilimi.png")
    print("- grafik3_medyan_ve_timeout_egilimi.png")


if __name__ == "__main__":
    main()