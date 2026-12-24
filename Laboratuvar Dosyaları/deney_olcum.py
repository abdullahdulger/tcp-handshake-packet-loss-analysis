import csv
import json
import os
import platform
import random
import socket
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone

HOST = "127.0.0.1"
PORT = 5001
TIMEOUT_SEC = 3.0
RANDOM_SEED = 42
TEK_SENARYO_TEKRAR = 100

SENARYOLAR = [
    {"senaryo": "normal", "yon": "yok", "gecikme_ms": 0, "kayip_yuzde": 0, "tekrar": TEK_SENARYO_TEKRAR},
    {"senaryo": "syn_kontrol", "yon": "syn", "gecikme_ms": 40, "kayip_yuzde": 0, "tekrar": TEK_SENARYO_TEKRAR},
    {"senaryo": "synack_kontrol", "yon": "synack", "gecikme_ms": 40, "kayip_yuzde": 0, "tekrar": TEK_SENARYO_TEKRAR},
    {"senaryo": "syn_kayip_1", "yon": "syn", "gecikme_ms": 40, "kayip_yuzde": 1, "tekrar": TEK_SENARYO_TEKRAR},
    {"senaryo": "syn_kayip_5", "yon": "syn", "gecikme_ms": 40, "kayip_yuzde": 5, "tekrar": TEK_SENARYO_TEKRAR},
    {"senaryo": "syn_kayip_10", "yon": "syn", "gecikme_ms": 40, "kayip_yuzde": 10, "tekrar": TEK_SENARYO_TEKRAR},
    {"senaryo": "syn_kayip_25", "yon": "syn", "gecikme_ms": 40, "kayip_yuzde": 25, "tekrar": TEK_SENARYO_TEKRAR},
    {"senaryo": "synack_kayip_1", "yon": "synack", "gecikme_ms": 40, "kayip_yuzde": 1, "tekrar": TEK_SENARYO_TEKRAR},
    {"senaryo": "synack_kayip_5", "yon": "synack", "gecikme_ms": 40, "kayip_yuzde": 5, "tekrar": TEK_SENARYO_TEKRAR},
    {"senaryo": "synack_kayip_10", "yon": "synack", "gecikme_ms": 40, "kayip_yuzde": 10, "tekrar": TEK_SENARYO_TEKRAR},
    {"senaryo": "synack_kayip_25", "yon": "synack", "gecikme_ms": 40, "kayip_yuzde": 25, "tekrar": TEK_SENARYO_TEKRAR},
]


def run_cmd(cmd, capture=False):
    if capture:
        res = subprocess.run(cmd, shell=True, check=True, text=True, capture_output=True)
        return res.stdout.strip()
    subprocess.run(cmd, shell=True, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return ""


def lo_offload_kapat():
    try:
        run_cmd("sudo ethtool -K lo gso off gro off tso off")
    except subprocess.CalledProcessError:
        pass


def temizle_tc():
    try:
        run_cmd("sudo tc qdisc del dev lo root")
    except subprocess.CalledProcessError:
        pass


def sistem_bilgisi_kaydet(dosya_yolu, senaryo_sirasi):
    try:
        tc_surum = run_cmd("tc -V", capture=True)
    except Exception:
        tc_surum = "bilinmiyor"

    try:
        tshark_surum = run_cmd("tshark -v | head -n 1", capture=True)
    except Exception:
        tshark_surum = "bilinmiyor"

    meta = {
        "tarih_utc": datetime.now(timezone.utc).isoformat(),
        "isletim_sistemi": platform.platform(),
        "kernel": platform.release(),
        "python_surum": sys.version.split()[0],
        "iproute2_tc_surum": tc_surum,
        "tshark_surum": tshark_surum,
        "timeout_sec": TIMEOUT_SEC,
        "random_seed": RANDOM_SEED,
        "host": HOST,
        "port": PORT,
        "senaryo_calisma_sirasi": senaryo_sirasi,
    }
    with open(dosya_yolu, "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)


def set_netem(yon, gecikme_ms, kayip_yuzde):
    temizle_tc()
    if yon == "yok" or (gecikme_ms == 0 and kayip_yuzde == 0):
        return

    run_cmd("sudo tc qdisc add dev lo root handle 1: prio")

    netem_parcalari = []
    if gecikme_ms > 0:
        netem_parcalari.append(f"delay {gecikme_ms}ms")
    if kayip_yuzde > 0:
        netem_parcalari.append(f"loss {kayip_yuzde}%")
    netem_str = " ".join(netem_parcalari)

    run_cmd(f"sudo tc qdisc add dev lo parent 1:3 handle 30: netem {netem_str}")

    # TCP bayraklari: SYN = 0x02, ACK = 0x10 (maske 0x12)
    # SYN=1, ACK=0 -> 0x02/0x12
    # SYN=1, ACK=1 -> 0x12/0x12
    if yon == "syn":
        try:
            run_cmd(
                f"sudo tc filter add dev lo protocol ip parent 1:0 prio 3 flower "
                f"ip_proto tcp dst_ip {HOST} dst_port {PORT} tcp_flags 0x02/0x12 flowid 1:3"
            )
        except subprocess.CalledProcessError:
            run_cmd(
                f"sudo tc filter add dev lo protocol ip parent 1:0 prio 3 u32 "
                f"match ip protocol 6 0xff "
                f"match ip dst {HOST} "
                f"match ip dport {PORT} 0xffff "
                f"match u32 0x00020000 0x00120000 at nexthdr+12 "
                f"flowid 1:3"
            )
    elif yon == "synack":
        try:
            run_cmd(
                f"sudo tc filter add dev lo protocol ip parent 1:0 prio 3 flower "
                f"ip_proto tcp src_ip {HOST} src_port {PORT} tcp_flags 0x12/0x12 flowid 1:3"
            )
        except subprocess.CalledProcessError:
            run_cmd(
                f"sudo tc filter add dev lo protocol ip parent 1:0 prio 3 u32 "
                f"match ip protocol 6 0xff "
                f"match ip src {HOST} "
                f"match ip sport {PORT} 0xffff "
                f"match u32 0x00120000 0x00120000 at nexthdr+12 "
                f"flowid 1:3"
            )


def filtre_sayaci_oku():
    try:
        return run_cmd("sudo tc -s filter show dev lo", capture=True)
    except subprocess.CalledProcessError:
        return ""


def tshark_baslat(pcap_yolu):
    try:
        proc = subprocess.Popen(
            ["sudo", "tshark", "-i", "lo", "-f", f"tcp port {PORT}", "-w", pcap_yolu],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(0.4)
        return proc
    except Exception:
        return None


def tshark_durdur(proc):
    if proc is None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=3)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def tek_baglanti_olcumu(host=HOST, port=PORT, timeout_sec=TIMEOUT_SEC):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout_sec)

    connect_ms = None
    app_exchange_ms = None
    yerel_port = ""
    durum = "basarili"
    hata_turu = ""

    try:
        t0 = time.perf_counter()
        s.connect((host, port))
        t1 = time.perf_counter()
        connect_ms = (t1 - t0) * 1000.0
        yerel_port = s.getsockname()[1]

        t2 = time.perf_counter()
        s.sendall(b"MERHABA")
        resp = s.recv(1024)
        t3 = time.perf_counter()

        if not resp:
            durum = "hata"
            hata_turu = "BosYanit"
        else:
            app_exchange_ms = (t3 - t2) * 1000.0

    except TimeoutError:
        try:
            yerel_port = s.getsockname()[1]
        except Exception:
            yerel_port = ""
        durum = "timeout"
        hata_turu = "TimeoutError"
    except OSError as exc:
        try:
            yerel_port = s.getsockname()[1]
        except Exception:
            yerel_port = ""
        durum = "hata"
        hata_turu = type(exc).__name__
    finally:
        s.close()

    return {
        "yerel_port": yerel_port,
        "connect_ms": round(connect_ms, 4) if connect_ms is not None else "",
        "app_exchange_ms": round(app_exchange_ms, 4) if app_exchange_ms is not None else "",
        "timeout_sec": timeout_sec,
        "durum": durum,
        "hata_turu": hata_turu,
    }


def filtre_calisiyor_mu_kontrol():
    """Tek bir baglantiyla SYN filtresinin paket yakalayip yakalamadigini kontrol eder."""
    set_netem("syn", 40, 0)
    _ = tek_baglanti_olcumu(HOST, PORT, 1.0)
    cikti = filtre_sayaci_oku()
    temizle_tc()
    if not cikti or "hits 0" in cikti or "success 0" in cikti:
        print("UYARI: lo arayuzunde SYN filtresi paket yakalamamis olabilir. tc_filtre_sayaclari.log kontrol edilmeli.")
        print(cikti)


def senaryo_calistir(cfg, pcap_klasor="pcap_kayitlari", log_dosya=None):
    senaryo = cfg["senaryo"]
    yon = cfg["yon"]
    gecikme_ms = cfg["gecikme_ms"]
    kayip_yuzde = cfg["kayip_yuzde"]
    tekrar = cfg["tekrar"]

    os.makedirs(pcap_klasor, exist_ok=True)
    pcap_dosya = os.path.join(pcap_klasor, f"{senaryo}.pcapng")

    set_netem(yon, gecikme_ms, kayip_yuzde)
    tshark_proc = tshark_baslat(pcap_dosya)

    kayitlar = []
    try:
        for i in range(1, tekrar + 1):
            deneme_id = f"{senaryo}_{i:03d}"
            sonuc = tek_baglanti_olcumu(HOST, PORT, TIMEOUT_SEC)
            kayitlar.append({
                "senaryo": senaryo,
                "deneme_id": deneme_id,
                "deneme_no": i,
                "yon": yon,
                "hedef_gecikme_ms": gecikme_ms,
                "hedef_kayip_yuzde": kayip_yuzde,
                "yerel_port": sonuc["yerel_port"],
                "connect_ms": sonuc["connect_ms"],
                "app_exchange_ms": sonuc["app_exchange_ms"],
                "timeout_sec": sonuc["timeout_sec"],
                "durum": sonuc["durum"],
                "hata_turu": sonuc["hata_turu"],
                "pcap_dosya": pcap_dosya,
            })
            time.sleep(0.01)

        if yon != "yok" and log_dosya is not None:
            sayac_cikti = filtre_sayaci_oku()
            log_dosya.write(f"=== {senaryo} (yon={yon}, gecikme={gecikme_ms}ms, kayip=%{kayip_yuzde}) ===\n")
            log_dosya.write(sayac_cikti + "\n\n")
    finally:
        tshark_durdur(tshark_proc)
        temizle_tc()

    return kayitlar


if __name__ == "__main__":
    lo_offload_kapat()

    rng = random.Random(RANDOM_SEED)
    karisik_senaryolar = list(SENARYOLAR)
    rng.shuffle(karisik_senaryolar)
    senaryo_sirasi = [s["senaryo"] for s in karisik_senaryolar]

    sistem_bilgisi_kaydet("deney_ortam_bilgisi.json", senaryo_sirasi)

    server_proc = subprocess.Popen(
        [sys.executable, "server.py"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(0.5)

    tum_satirlar = []
    try:
        filtre_calisiyor_mu_kontrol()

        with open("tc_filtre_sayaclari.log", "w", encoding="utf-8") as log_f:
            for cfg in karisik_senaryolar:
                satirlar = senaryo_calistir(cfg, pcap_klasor="pcap_kayitlari", log_dosya=log_f)
                basarili_ms = [float(x["connect_ms"]) for x in satirlar if x["durum"] == "basarili" and x["connect_ms"] != ""]
                timeout_sayisi = sum(1 for x in satirlar if x["durum"] == "timeout")
                hata_sayisi = sum(1 for x in satirlar if x["durum"] == "hata")

                if basarili_ms:
                    print(
                        f"{cfg['senaryo']:16s} -> basarili: {len(basarili_ms):3d}/{cfg['tekrar']} | "
                        f"ort: {statistics.mean(basarili_ms):7.2f} ms | "
                        f"medyan: {statistics.median(basarili_ms):7.2f} ms | "
                        f"timeout: {timeout_sayisi:2d} | hata: {hata_sayisi:2d}"
                    )
                else:
                    print(
                        f"{cfg['senaryo']:16s} -> basarili:   0/{cfg['tekrar']} | "
                        f"timeout: {timeout_sayisi:2d} | hata: {hata_sayisi:2d}"
                    )
                tum_satirlar.extend(satirlar)
    finally:
        server_proc.terminate()
        temizle_tc()

    fieldnames = [
        "senaryo",
        "deneme_id",
        "deneme_no",
        "yon",
        "hedef_gecikme_ms",
        "hedef_kayip_yuzde",
        "yerel_port",
        "connect_ms",
        "app_exchange_ms",
        "timeout_sec",
        "durum",
        "hata_turu",
        "pcap_dosya",
    ]
    with open("sonuclar_ana_deney.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(tum_satirlar)

    print("\nTamamlandi! Ciktilar:")
    print("- sonuclar_ana_deney.csv (1100 deneme)")
    print("- pcap_kayitlari/<senaryo>.pcapng")
    print("- tc_filtre_sayaclari.log")
    print("- deney_ortam_bilgisi.json")