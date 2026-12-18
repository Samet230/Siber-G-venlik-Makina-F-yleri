# WSR 500 Pasif Ağ İzleme Raporu

Referans OT trafiği (Modbus TCP) üzerinde gerçek araç çıktılarıyla analiz · Safety 4.0 Bootcamp · Aralık 2026

## 1. Özet

Bu rapor, WSR 500 tipi bir kolileme hattının ağında pasif dinleme yapıldığında hangi bulguların beklenebileceğini, **gerçek bir Modbus TCP SCADA test düzeneğinden alınmış açık pcap kayıtları** üzerinde gösterir. Üretilmiş (simüle) veri kullanılmamıştır; tüm sayılar kayıtlardan tshark ile çıkarılmıştır.

- Referans trafik çok düzenlidir: tek bir kalıcı Modbus oturumu her 0,313 saniyede (dakikada ≈192) aynı 11 register’ı okur.
- Proses verisi neredeyse sabittir (11 register’dan 10’u hiç değişmez), bu da güçlü bir referans (baseline) sağlar.
- İkinci bir istemci ≈2,9 saniyede bir kısa ömürlü oturum açıp yazma (fonksiyon 6) yapar; isteği 1’er baytlık TCP parçalarıyla gönderdiği için tshark yalnızca yanıtları Modbus olarak çözer.
- MITM (ARP zehirleme) kaydında saldırgan ≈5 dakika boyunca trafiği kendi üzerinden geçirir. Polling hızı ve TCP metrikleri değişmez; saldırı yalnızca **MAC–IP eşleşmesi ve ARP** üzerinden görünür.
- Emniyet olayları bu verilerde yoktur; emniyet PLC’si ayrı hatta olduğundan pasif dinlemede görünmemesi de beklenir.

## 2. Kapsam ve dürüstlük notu

WSR 500’ün gerçek ağ trafiği kamuya açık değildir ve ben bir WSR 500’e erişemem. Bu nedenle analiz, benzer bir OT ağını temsil eden açık veri üzerinde yapılmış, WSR 500 varlıklarıyla eşleştirme ise **varsayım** olarak işaretlenmiştir (Bölüm 7). Kayıtlar 2018’de bir laboratuvar test düzeneğinde alınmıştır, bir üretim hattında değil.

## 3. Veri kaynağı ve araçlar

| Öğe | Bilgi |
| --- | --- |
| Veri seti | ICS Cybersecurity PCAP repository, Coimbra Üniversitesi (Portekiz), “modbus TCP SCADA #1” |
| Kullanılan kayıtlar | captures1\_v2/clean/eth2dump-clean-1h\_1.pcap ve captures1\_v2/mitm/eth2dump-mitm-change-5m-1h\_1.pcap |
| Lisans | Depo içeriği CC BY 3.0; makale atıfı istenir (Kaynakça) |
| Temiz kayıt | 2018-09-08 20:54:30 – 21:54:29, 3599,8 s, 72.150 çerçeve, 4.868 kB, ≈10 kbps, ortalama paket 67,5 bayt |
| MITM kaydı | 2018-08-23 23:15:55 – 2018-08-24 00:15:54, 3599,6 s, ≈69 bin çerçeve, 4.600 kB, ≈10 kbps |
| Araçlar | TShark (Wireshark) 4.2.2, capinfos, Python 3 (tshark çıktısını işlemek için) |

Analiz tamamen çevrimdışı ve pasiftir: pcap dosyaları okunmuş, ağa hiçbir paket gönderilmemiştir. Zeek, Suricata ve Malcolm bu raporda çalıştırılmamıştır.

## 4. Yöntem

Sırasıyla protokol hiyerarşisi (`tshark -q -z io,phs`), IP ve TCP konuşmaları (`-z conv,ip`, `-z conv,tcp`), Modbus alanları (`-Y modbus -T fields -e modbus.func_code ...`), zamanlama (istek aralıkları, `modbus.response_time`), ARP ve MAC–IP eşleşmeleri ile TCP anomali işaretleri (`tcp.analysis.retransmission`) incelenmiştir.

## 5. Bölüm A: Referans (temiz) trafik

### 5.1 Protokol dağılımı

| Katman | Çerçeve |
| --- | --- |
| Ethernet (toplam) | 72.150 |
| LLC/STP | 1.800 (≈2 saniyede bir) |
| IPv4 | 66.299 |
| TCP | 65.601 |
| Modbus/TCP | 24.245 |
| ARP | 3.438 |
| UDP | 672 (DHCP 449, LLMNR 13) |
| IGMP | 26 |
| IPv6 | 613 (ICMPv6 524) |

### 5.2 Varlıklar ve konuşmalar

| IP | MAC | Rol (gözlenen) | Not |
| --- | --- | --- | --- |
| 172.27.224.250 | 00:80:f4:09:51:3b | Modbus sunucusu (port 502) | TTL 64 |
| 172.27.224.70 | 00:0c:29:9d:9e:9e | Kalıcı polling yapan istemci | TTL 128 |
| 172.27.224.251 | 48:5b:39:64:40:79 | Kısa oturumlarla yazma yapan istemci | 1.242 ARP çerçevesi |
| 10.254.0.194 | 00:0c:29:4d:51:16 | Farklı alt ağdan ARP sorguları | 816 ARP isteği (hedef 10.254.0.254) |

Baskın konuşma .70 ↔ .250:502 arasındaki tek TCP oturumudur (34.503 çerçeve, 2.427 kB, 3599,8 s). .251 ile .250:502 arasında ise her biri ≈1,47 saniye süren, 25 çerçeveli çok sayıda kısa oturum vardır (toplam 31.098 çerçeve).

### 5.3 Modbus davranışı

| Gözlem | Değer |
| --- | --- |
| Okuma (fonksiyon 3) | 11.510 istek/yanıt çifti, hepsi .70 → .250, başlangıç adresi 0, 11 register |
| Yazma (fonksiyon 6) yanıtı | 1.242, hepsi .250 → .251 |
| Polling aralığı | ortalama 0,3132 s, medyan 0,3120 s, p99 0,3167 s, en küçük 0,1377 s, en büyük 5,4851 s |
| Polling hızı | dakikada 192–193 |
| Yanıt süresi | medyan 7,06 ms, p95 11,56 ms, p99 12,24 ms, en büyük 21,04 ms |
| 1 saniyeyi aşan boşluk | 3 adet (4,04 s, 2,85 s, 5,49 s) |
| Register değerleri | reg0 = 1 (sabit), reg1–5 ve reg7–10 = 0 (sabit), reg6 = 30 (11.501 kez) veya 31 (9 kez) |

### 5.4 Dikkat çeken gözlemler

- **Parçalı istek:** .251 oturumlarının ilk veri çerçevelerinde 12 baytlık Modbus isteği 1’er baytlık TCP segmentleri halinde (≈250 µs arayla) gelir. İlk baytlar 00 01 00 00 00 06 01 06 olarak okunur (işlem no 1, uzunluk 6, birim 1, fonksiyon 6). Tshark isteği Modbus olarak çözmez, yalnızca yanıtı çözer. Bu tür davranış, basit imza tabanlı izleme araçları için kör nokta olabilir.
- **Başka alt ağdan ARP:** 10.254.0.194 cihazı kayıt boyunca 816 ARP isteği gönderir. Referans gürültü olarak not edilmeli, aksi halde yanlış alarm üretir.
- **Servis trafiği:** STP (1.800 çerçeve), DHCP keşfi (449 çerçeve, 0.0.0.0 → 255.255.255.255), LLMNR ve IGMP yayınları normal arka plan gürültüsüdür.

## 6. Bölüm B: MITM (ARP zehirleme) kaydı

| Gözlem | Değer |
| --- | --- |
| Saldırgan | MAC 00:0c:29:e6:14:0d, kendi IP’si 172.27.224.80 |
| Aktif pencere | 299,7 s – 602,8 s (≈5 dakika), 1.971 çerçeve |
| ARP davranışı | 299,72 s’de .70 ve .250 için ARP isteği, ardından ≈1,01 saniye aralıkla .250’ye “172.27.224.70 benim” diyen 37 ARP yanıtı |
| Wireshark uyarısı | 34 çerçeve “duplicate address” işaretli |
| MAC–IP eşleşmesi | IP .70 iki farklı MAC ile görülür (meşru MAC 20.350 çerçeve, saldırgan MAC 1.923 çerçeve) |
| Trafik yönlenmesi | Pencerede 977 yanıtın 961’i saldırgan MAC’e gönderildi; 977 isteğin 961’i saldırgan MAC kaynaklı |
| Polling hızı | dakikada 191–192, değişmedi |
| TCP retransmission/dup-ACK | MITM kaydında 48 (pencerede 4), temiz kayıtta 46, anlamlı fark yok |
| Register değerleri | reg6 pencerede 30 (948) / 31 (29), pencere dışında 30 (9.788) / 31 (269) |

**Yorum:** Saldırgan trafiği araya girerek aktarır; hat performansı ve TCP metrikleri bozulmaz, yani gecikme veya hız eşiğine bakan bir izleme saldırıyı kaçırır. Kayıt adındaki “change” ifadesi değer değiştirmeyi akla getirse de bu kayıtta register değerlerinde belirgin bir değişiklik gözlemlemedim; bunu kanıtlayamam.

Not: Aynı kayıtta 45. dakika civarında dakikalık polling sayısı 108’e düşmüştür. Nedenini belirleyemedim.

## 7. WSR 500 ile eşleştirme (varsayım)

| Referans veride | WSR 500 karşılığı (varsayım) | Anlamı |
| --- | --- | --- |
| .250 (Modbus sunucusu) | A1 Üretim PLC’si | Saha katmanı, dışarıdan doğrudan erişilmemeli |
| .70 (kalıcı polling) | A3 HMI / izleme istemcisi | Beklenen tek sürekli istemci |
| .251 (kısa oturum, yazma) | A5/A9 uzak servis veya mühendislik istemcisi | Yazma yetkisi yalnızca bu istemcide olmalı |
| 10.254.0.194 ARP | Bölge dışı, kontrolsüz cihaz | Segmentasyon eksikliği göstergesi |
| .80 saldırgan | Wi-Fi/USB üzerinden yakın erişim (T4) | Bölge 2’den araya girme |
| (yok) | A2 Emniyet PLC’si | Ayrı hat olduğu için pasif dinlemede görünmemeli |

## 8. Tespit önerileri

Eşikler referans veriden türetilmiştir. “Gözlendi” ifadesi, kuralın bu kayıtta tetikleneceğini gösteren bir bulgunun görüldüğü anlamına gelir; kurallar bir izleme aracında çalıştırılıp test edilmemiştir.

| Kural | Eşik (referans veriden) | MITM kaydında |
| --- | --- | --- |
| IP başına tek MAC, ARP çakışması | .70 için tek MAC | Gözlendi (iki MAC, 34 duplicate işareti) |
| Modbus istemci izin listesi | Yalnızca .70 ve .251 | Gözlendi (yeni MAC .70 adıyla konuştu) |
| Yazma (fonksiyon 5/6/15/16) yalnızca yetkili kaynaktan | Sadece .251 | Bu kayıtta yazma anomalisi görülmedi |
| Polling periyodu sapması | 0,313 s ± küçük sapma, p99 0,317 s | Tetiklenmez (saldırı polling’i bozmadı) |
| Yanıt süresi | referans en büyük 21 ms | MITM kaydında hesaplanmadı |
| Yeni alt ağdan ARP | 10.254.0.x (yalnızca referans gürültü) | Referansta zaten var, ayrı kural gerekir |

## 9. Sınırlamalar ve sonraki adımlar

- Veri WSR 500’e ait değildir; 2018’de bir laboratuvar test düzeneğinde, tek saatlik pencerelerle alınmıştır.
- Yalnızca tshark kullanıldı. Zeek (conn.log, modbus.log) ve Suricata ile aynı pcap’in tekrar analizi sonraki adım olabilir.
- Emniyet olayları (acil stop, kapı kilidi, ışık perdesi) bu verilerde bulunmaz.
- Daha uzun kayıtlar (6 saatlik varyantlar) ve DoS saldırıları (SYN, ping, Modbus sorgu seli) aynı depoda mevcuttur ve karşılaştırma için kullanılabilir.

## 10. Kaynakça

- Frazão, I., Abreu, P. H., Cruz, T., Araújo, H., Simões, P. (2018). Denial of Service Attacks: Detecting the frailties of machine learning algorithms in the Classification Process. CRITIS 2018, Springer. DOI 10.1007/978-3-030-05849-4\_19
- ICS\_PCAPS deposu: github.com/tjcruz-dei/ICS\_PCAPS (sürüm “MODBUSTCP#1”)
- Cyber-security Modbus ICS dataset, IEEE DataPort, DOI 10.21227/pjff-1a03
- TShark (Wireshark) 4.2.2
