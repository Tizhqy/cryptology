# Report Workspace

Dr. Hakan AYDIN'ın proje föyündeki 11 zorunlu başlık sırasına göre tamamlanmış teknik rapor metni ve gerçek `4 × 10` ölçüm tabloları [`TEKNIK_RAPOR.md`](./TEKNIK_RAPOR.md) dosyasında yer alır:

- [`TEKNIK_RAPOR.md`](./TEKNIK_RAPOR.md): Kapak, 1. Giriş, 2. Sistem Mimarisi, 3. Güvenli Mod Akışı, 4. Anahtar Dağıtım Yöntemleri (`results/benchmark_summary.csv` gerçek verileri + kuantum dayanıklılığı analizi), 5. Manuel AES, 6. Wireshark Analizi, 7. Karşılaşılan Sorunlar ve Çözümler, 8. Sonuç, 9. Görev Dağılımı & GitHub Commit Özeti, Ekler ve Kaynakça.
- [`../../experiments/manual_aes/MANUEL_AES_RAPORU.md`](../../experiments/manual_aes/MANUEL_AES_RAPORU.md): Kütüphanesiz AES-128 aşamalarının genişletilmiş matematiksel ek raporu.

## PDF Çıktısı Alma (6–10 Sayfa)

1. İki bilgisayarlı son Wireshark ekran görüntülerini (`Follow TCP Stream` — güvensiz açık metin ve güvenli şifreli akış) Bölüm 6'ya ekleyin.
2. VS Code *Markdown PDF* eklentisi, Word veya `pandoc docs/report/TEKNIK_RAPOR.md -o Teknik_Rapor.pdf` komutuyla 6–10 sayfalık final PDF çıktısını üretin.
