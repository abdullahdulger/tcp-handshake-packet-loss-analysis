# BİBTED — TCP el sıkışması

Word ve PDF makale ile toplu revizyon raporu kök dizindedir.

## Veri ve kod akışı
- `Laboratuvar Dosyaları/deney_olcum.py`: tarihsel deney betiği; `server.py` ve `client.py` özgün laboratuvar kodlarıdır. Deney betiği soket ölçümlerini `sonuclar_ana_deney.csv` dosyasına, tshark yakalamalarını `pcap_kayitlari/` dizinine yazar.
- `Deney Verileri/sonuclar_ana_deney.csv`: özgün 1100 deneme; 11 PCAPNG dosyası özgün paket yakalamalarıdır. JSON ve log tarihsel ortam ve yapılandırma kayıtlarıdır.
- `analiz_ve_pcap_dogrulama.py`: mevcut ham CSV ve PCAPNG kayıtlarını okur; yeni ağ deneyi yapmaz. `yeniden_uretilen/` altında tablo3 (PCAP), tablo4 (başarılı bağlantı gecikmeleri), tablo5 (Mann–Whitney, Holm, Cliff delta), tablo6 (timeout, Fisher, güven aralıkları), PCAP eşleşme/tekrar port/eşleşmeyen kayıtları, deney geçerlilik özeti ve Şekil 2–4 üretilir. tablo3_pcap_ozeti.csv tablo3.csv ile aynı içeriğin alternatif adıdır.
- `timeout_asama_denetimi.csv`: tarihsel deney kodu ve ham CSV üzerinden yapılan ayrı revizyon denetimi; ana analiz betiğinin otomatik çıktısı değildir.
- `sekil1_deney_topolojisi.png`: deney topolojisi çizimi, ölçüm çıktısı değildir.
- `grafik_ciz_eski.py`: özgün grafik betiği, yalnızca tarihsel kayıt; güncel makale için kullanılmaz.

## Mevcut sonuçları yeniden üretme
Paket kökünde Python ile:

```sh
python -m pip install -r "Laboratuvar Dosyaları/requirements.txt"
python "Laboratuvar Dosyaları/analiz_ve_pcap_dogrulama.py"
```

Yeni deney, yönetici yetkisi veya tshark gerekmez. Bootstrap seed 42, B=5000. Paket düzenlemesinden sonra analiz çalıştırılmış ve mevcut çıktıların SHA-256 değerleri değişmemiştir. Temiz sanal ortam kurulumu ayrıca test edilmemiştir.

## Yeni deney (isteğe bağlı)
Özgün deney betikleri yalnızca ayrı, boş ve izole Linux/WSL2 çalışma dizininde çalıştırılmalıdır; sudo, iproute2, ethtool ve tshark gerekir. Betik loopback ağ ayarlarını değiştirir. Ham verilerin bulunduğu dizinde çalıştırmayın. Yeni deney yapılmamıştır. Tarihsel betiklerin deneyde kullanılan sürüm olduğu yazar teyidine tabidir. Gerçekleşen kayıp oranı tarihsel sayaç eksikliği nedeniyle doğrulanamaz.

Danışman kontrolü sonrasında yayıncı/APA 6 teyitleri, yazar bilgileri, benzerlik raporu, telif formu ve kör hakemlik koşulları tamamlanmalıdır.


## Danışman onayı öncesi
Telif_Hakki_Devir_Formu_Imzasiz.docx taslaktır; yazar sırası, katkı, etik ve çıkar çatışması beyanları, iletişim bilgileri ve imzalar henüz kesinleşmemiştir. Benzerlik raporu alınmamıştır. Kaynakça yayıncı/DOI/Crossref son teyidi ve APA 6 denetimi tamamlanmamıştır. Paket danışman incelemesi içindir, doğrudan dergi gönderimi için değildir.

## Son kaynakça düzenlemesi
Nepomuceno vd. yazar adları MDPI kaydına göre düzeltildi (https://www.mdpi.com/2306-5729/8/8/134/xml). Podanev yazımı yazar ve IIT Delhi kaydıyla teyit edildi (https://library.iitd.ac.in/research/publications/W4205516914/). Jaiswal DOI ve sayfaları Crossref kaynaklı NDL kaydıyla uyumlu (https://ndlsearch.ndl.go.jp/books/R100000136-I1360574094359305984). Mücke konferans bilgisi kurumsal kayıtla uyumlu (https://reposit.haw-hamburg.de/handle/20.500.12738/19116?locale=en). Kaynakça italikleri, asılı girinti ve bazı konferans künyeleri düzenlendi. Doğrudan Crossref API erişimi başarısız; 17 kaynağın tamamı için bağımsız yayıncı teyidi ve APA 6 metin içi atıf denetimi tamamlanmadı. Yeni PDF dokuz sayfa; genel önizleme kontrol edildi. Paket danışman incelemesi içindir.

## Feedback 4 güncellemesi
Aşama 3 temiz ortam kurulumu denendi ancak başarısız oldu; mevcut eş sürümlü ortamda yeniden üretim başarılı (Yeniden_Uretim_Gunlugu.txt). Kaynak ve biçim kontrollerinin açık maddeleri Feedback4_Yanit_Tablosu.csv ve Kaynak_Dogrulama_Tablosu.csv içindedir. İdari durum için Idari_Etik_Son_Kontrol.md esas alınmalıdır.

## Feedback 4 son danışman paketi
Yazar dört kişisel beyanı teyit etti; finansman beyanı eklendi. Özgün veri ve kodlar ilk ZIP dosyasından aynen aktarıldı. Baskı için düzenlenen makale şekilleri özgün analiz çıktılarından görsel olarak farklıdır. Güncel şablon/form, doğrudan yayıncı erişimi (8 kaynak), özgün PyPI kurulumu, tarihsel betik kökeni, yazar sırası/katkı, AI açıklaması, anonimlik, imzalı telif ve benzerlik raporu açık. Dergiye doğrudan gönderilmemelidir.
