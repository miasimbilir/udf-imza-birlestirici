#!/usr/bin/env python3
"""İmzalı sertifika niteliği denetimi (bulgu 09, karar 28.11.2026).

İmzacı kimliği (issuer, seri) imzalanan veriye dahil değildir; CAdES imzasında
imzanın hangi sertifikayla atıldığını imzaya bağlayan, imzalı
signingCertificateV2 (eski araçlarda SHA-1'li signingCertificate) niteliğidir.
Uyuşmazlık birleştirmeyi DURDURMAZ, açık uyarı üretir; nitelik yoksa bilgi notu.

Veriler testler/veri/ içindedir ve SENTETİKTİR (bkz. veri_uret.py). Sentetik
nüshalarda bu nitelik yoktur; testler arabulucunun imzasını nitelik ekleyerek
bellekte yeniden imzalar.
"""
import hashlib
import os
import sys
import unittest

KOK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KOK)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import birlestirici as b          # noqa: E402
import cms_imza as cms            # noqa: E402
import imza_dogrula as dog        # noqa: E402
import test_birlestirici as tb    # noqa: E402
from udf_ortak import udf_oku     # noqa: E402

OID_V2 = bytes.fromhex("060b2a864886f70d010910022f")     # signingCertificateV2
OID_V1 = bytes.fromhex("060b2a864886f70d010910020c")     # signingCertificate
ARB = "DENEME ARABULUCU"


def sert_bilgi(c):
    return cms.sertifika_bilgi(c, cms.coz_tlv(c)[0])


def tam_sayi(n):
    return cms.tlv(0x02, n.to_bytes(n.bit_length() // 8 + 1, "big"))


def veren_seri(sert, seri=None, veren=None):
    """IssuerSerial { GeneralNames { [4] directoryName }, serialNumber }"""
    x = sert_bilgi(sert)
    adlar = cms.tlv(0x30, cms.tlv(0xA4, veren or x["issuer_der"]))
    return cms.tlv(0x30, adlar + tam_sayi(x["seri"] if seri is None else seri))


def ess_nitelik(sert, v2=True, ozet_adi=None, alg_yaz=True, veren_seri_=True,
                ozet=None, alg_oid_der=None, ek_deger=False, **vs):
    """signingCertificate(V2) niteliğini (Attribute) kurar."""
    ozet_adi = ozet_adi or ("sha256" if v2 else "sha1")
    kimlik = b""
    if v2 and alg_yaz:
        kimlik += cms.tlv(0x30, cms.tlv(0x06, alg_oid_der or dog.OZET_OID_DER[ozet_adi]))
    kimlik += cms.tlv(0x04, hashlib.new(ozet_adi, sert).digest() if ozet is None else ozet)
    if veren_seri_:
        kimlik += veren_seri(sert, **vs)
    deger = cms.tlv(0x30, cms.tlv(0x30, cms.tlv(0x30, kimlik)))
    return cms.tlv(0x30, (OID_V2 if v2 else OID_V1) +
                   cms.tlv(0x31, deger * (2 if ek_deger else 1)))


def nitelik_ekle(si, n, d, ekler):
    """SignerInfo'nun signedAttrs'ine nitelik ekleyip arabulucu anahtarıyla
    yeniden imzalar (tb.imzaci_degistir'in nitelik ekleyen hali)."""
    s = cms.coz_tlv(si)[0]
    f = cms.coz_tlv(si, s[3], s[4])
    assert f[3][0] == 0xA0
    govde = si[f[3][3]:f[3][4]] + b"".join(ekler)
    imza = tb.rsa_imzala(n, d, cms.tlv(0x31, govde))
    return cms.tlv(0x30, b"".join(cms.ham(si, x) for x in f[:3]) + cms.tlv(0xA0, govde) +
                   cms.ham(si, f[4]) + cms.tlv(0x04, imza) +
                   b"".join(cms.ham(si, x) for x in f[6:]))


class Temel(tb.GeciciKlasor):
    def arb_sertifikasi(self, sd):
        return next(c for c in sd["sertifikalar"] if sert_bilgi(c)["ad"] == ARB)

    def nitelikli(self, ad, *nitelikler, kaynak="nusha-arb-a", sonra=None):
        """Arabulucu imzasına nitelikler(sert) -> [Attribute] ekler; nüsha yolu döner."""
        n, d = tb.arb_anahtari()

        def islem(sd):
            i = self.arb_imzasi_indeksi(sd)
            sert = self.arb_sertifikasi(sd)
            sd["imzalar"][i] = nitelik_ekle(sd["imzalar"][i], n, d,
                                            [nit(sert) for nit in nitelikler])
            if sonra:
                sonra(sd)
        return self.sgn_degistir(tb.veri(kaynak), ad, islem)

    def arb_sonucu(self, yol):
        """(duzey, aciklama): arabulucu imzası için çekirdek denetimin sonucu."""
        sd = cms.coz(udf_oku(yol)["sgn"])
        bi = cms.imza_bilgi(sd["imzalar"][self.arb_imzasi_indeksi(sd)])
        return dog.imza_sertifikasi_denetle(bi, self.arb_sertifikasi(sd))

    def arb_notlari(self, liste):
        return [u for u in liste if ARB in u and "imzalı sertifika" in u]


class Eslesen(Temel):
    def test_v2_eslesir_uyari_ve_not_yok(self):
        # ortak imza gerçekte iki nüshada da aynıdır: ikisine de aynı nitelik eklenir
        yol = self.nitelikli("v2.udf", ess_nitelik)
        self.assertEqual(self.arb_sonucu(yol), (None, ""))
        r = b.denetle([yol, self.nitelikli("v2b.udf", ess_nitelik, kaynak="nusha-arb-b")])
        self.assertEqual(r["sertifika_uyarilari"], [])
        self.assertEqual(self.arb_notlari(r["uyarilar"]), [])
        self.assertFalse(any(i["sertifika_uyarisi"] for i in r["imzacilar"]))
        self.assertEqual([a["durum"] for a in r["adimlar"]], ["tamam"] * 8)
        t = b.incele_tek(yol)
        self.assertTrue(t["gecerli"])
        self.assertEqual(t["sertifika_uyarilari"], [])
        self.assertEqual(self.arb_notlari(t["bilgiler"]), [])

    def test_v2_ozet_algoritmasi_secenekleri(self):
        # hashAlgorithm yazılmamışsa SHA-256 varsayılır (RFC 5035); SHA-384/512,
        # issuerSerial'sız kimlik ve SHA-1'li V2 de eşleşmeli
        secenekler = [dict(alg_yaz=False), dict(ozet_adi="sha384"), dict(ozet_adi="sha512"),
                      dict(ozet_adi="sha1"), dict(veren_seri_=False)]
        for i, kw in enumerate(secenekler):
            with self.subTest(kw):
                yol = self.nitelikli(f"s{i}.udf", lambda s, kw=kw: ess_nitelik(s, **kw))
                self.assertEqual(self.arb_sonucu(yol), (None, ""))

    def test_veren_adi_farkli_dizgi_turuyle_yazilmissa_uyarilmaz(self):
        # aynı ad PrintableString yerine UTF8String ve farklı harf büyüklüğüyle:
        # bağlayıcı olan özettir, ad kodlaması farkı yersiz uyarı üretmemeli
        def baska_kodlama(sert):
            veren = sert_bilgi(sert)["issuer_der"]
            self.assertIn(b"\x13\x02TR", veren)
            return ess_nitelik(sert, veren=veren.replace(b"\x13\x02TR", b"\x0c\x02tr"))
        self.assertEqual(self.arb_sonucu(self.nitelikli("kod.udf", baska_kodlama)), (None, ""))


class OzetFarkli(Temel):
    def test_yanlis_ozet_uyarir_ama_durdurmaz(self):
        yol = self.nitelikli("yanlis.udf", lambda s: ess_nitelik(s, ozet=b"\x00" * 32))
        duzey, aciklama = self.arb_sonucu(yol)
        self.assertEqual(duzey, "uyari")
        self.assertIn("UYUŞMUYOR", aciklama)

        r = b.denetle([yol, tb.veri("nusha-arb-b")])              # durmadı
        self.assertEqual(len(r["sertifika_uyarilari"]), 1)
        uyari = r["sertifika_uyarilari"][0]
        self.assertIn(ARB, uyari)
        self.assertIn("signingCertificateV2", uyari)
        self.assertIn("UYUŞMUYOR", uyari)
        self.assertIn(uyari, r["uyarilar"])
        self.assertEqual([i["ad"] for i in r["imzacilar"] if i["sertifika_uyarisi"]], [ARB])
        imza = [a for a in r["adimlar"] if a["adim"] == "imza"][0]
        self.assertEqual(imza["durum"], "tamam")
        self.assertIn("UYARI: 1 imzada", imza["detay"])
        # birleşik belge üretildi ve imzalar değişmeden taşındı
        cikti = self.yaz(r["ad"], r["baytlar"])
        self.assertEqual(len(b.incele_tek(cikti)["imzacilar"]), 3)

    def test_sertifika_sonradan_degistirilmisse(self):
        # Bulgunun asıl senaryosu: imza ve imzalı nitelik özgün; dosyadaki sertifika,
        # aynı (issuer, seri) ve aynı açık anahtarı taşıyan BAŞKA bir sertifikayla
        # değiştirilmiş (zincir doğrulanmadığı için sertifikanın kendi imzası
        # bozuk olsa da fark edilmez). İmza matematiksel olarak hâlâ geçerlidir.
        def degistir(sd):
            for i, c in enumerate(sd["sertifikalar"]):
                if sert_bilgi(c)["ad"] == ARB:
                    sd["sertifikalar"][i] = c[:-1] + bytes([c[-1] ^ 0x01])
        yol = self.nitelikli("degisik.udf", ess_nitelik, sonra=degistir)
        t = b.incele_tek(yol)
        self.assertTrue(t["gecerli"])                             # imza geçerli…
        self.assertEqual(len(t["sertifika_uyarilari"]), 1)        # …ama uyarılı
        self.assertIn("UYUŞMUYOR", t["sertifika_uyarilari"][0])
        self.assertEqual([i["ad"] for i in t["imzacilar"] if i["sertifika_uyarisi"]], [ARB])
        # değiştirilmemiş hâli uyarısız
        self.assertEqual(b.incele_tek(self.nitelikli("ozgun.udf", ess_nitelik))
                         ["sertifika_uyarilari"], [])

    def test_ozet_dogru_ama_seri_ya_da_veren_farkli(self):
        baska_veren = cms.tlv(0x30, cms.tlv(0x31, cms.tlv(0x30, bytes.fromhex("0603550403") +
                                                          cms.tlv(0x0C, b"BASKA MAKAM"))))
        for i, kw in enumerate([dict(seri=12345), dict(veren=baska_veren)]):
            with self.subTest(kw):
                yol = self.nitelikli(f"vs{i}.udf", lambda s, kw=kw: ess_nitelik(s, **kw))
                duzey, aciklama = self.arb_sonucu(yol)
                self.assertEqual(duzey, "uyari")
                self.assertIn("seri numarası", aciklama)
                self.assertIn("özeti eşleşiyor", aciklama)

    def test_ayni_uyari_iki_nushada_bir_kez_yazilir(self):
        yanlis = lambda s: ess_nitelik(s, ozet=b"\x11" * 32)      # noqa: E731
        a = self.nitelikli("a.udf", yanlis)
        bb = self.nitelikli("b.udf", yanlis, kaynak="nusha-arb-b")
        r = b.denetle([a, bb])
        self.assertEqual(len(r["sertifika_uyarilari"]), 1)
        self.assertEqual(len(r["imzacilar"]), 3)


class NitelikYok(Temel):
    def test_bilgi_notu_uyari_degil(self):
        # sentetik nüshalar (openssl cms, CAdES değil) bu niteliği taşımaz
        r = b.denetle([tb.veri("nusha-arb-a"), tb.veri("nusha-arb-b")])
        self.assertEqual(r["sertifika_uyarilari"], [])
        self.assertFalse(any(i["sertifika_uyarisi"] for i in r["imzacilar"]))
        notlar = [u for u in r["uyarilar"] if "signingCertificateV2) yok" in u]
        self.assertEqual(len(notlar), 3)                          # imzacı başına bir not
        self.assertTrue(all("UYUŞMUYOR" not in u for u in r["uyarilar"]))
        self.assertNotIn("UYARI", [a for a in r["adimlar"] if a["adim"] == "imza"][0]["detay"])

    def test_tek_belgede_bilgi(self):
        t = b.incele_tek(tb.veri("nusha-arb-b"))
        self.assertTrue(t["gecerli"])
        self.assertEqual(t["sertifika_uyarilari"], [])
        self.assertEqual(len(t["bilgiler"]), 2)
        self.assertEqual(t["notlar"], [])                         # ana pencerede ⚠ çıkmaz

    def test_imzasiz_alandaki_nitelik_sayilmaz(self):
        # imzasız alana konan nitelik imzaya bağlı değildir: herkes ekleyebilir
        def imzasiza_ekle(sd):
            i = self.arb_imzasi_indeksi(sd)
            si = sd["imzalar"][i]
            s = cms.coz_tlv(si)[0]
            nit = ess_nitelik(self.arb_sertifikasi(sd), ozet=b"\x00" * 32)
            sd["imzalar"][i] = cms.tlv(0x30, si[s[3]:s[4]] + cms.tlv(0xA1, nit))
        yol = self.sgn_degistir(tb.veri("nusha-arb-a"), "imzasiz.udf", imzasiza_ekle)
        self.assertTrue(b.incele_tek(yol)["gecerli"])
        duzey, aciklama = self.arb_sonucu(yol)
        self.assertEqual(duzey, "bilgi")
        self.assertIn("yok", aciklama)


class Sha1V1(Temel):
    def test_v1_eslesir(self):
        v1 = lambda s: ess_nitelik(s, v2=False)                   # noqa: E731
        yol = self.nitelikli("v1.udf", v1)
        self.assertEqual(self.arb_sonucu(yol), (None, ""))
        r = b.denetle([yol, self.nitelikli("v1b.udf", v1, kaynak="nusha-arb-b")])
        self.assertEqual(r["sertifika_uyarilari"], [])
        self.assertEqual(self.arb_notlari(r["uyarilar"]), [])

    def test_v1_issuerserial_siz_eslesir(self):
        yol = self.nitelikli("v1s.udf", lambda s: ess_nitelik(s, v2=False, veren_seri_=False))
        self.assertEqual(self.arb_sonucu(yol), (None, ""))

    def test_v1_ozet_farkli(self):
        yol = self.nitelikli("v1y.udf", lambda s: ess_nitelik(s, v2=False, ozet=b"\x00" * 20))
        r = b.denetle([yol, tb.veri("nusha-arb-b")])
        self.assertEqual(len(r["sertifika_uyarilari"]), 1)
        self.assertIn("signingCertificate, SHA-1", r["sertifika_uyarilari"][0])
        self.assertIn("UYUŞMUYOR", r["sertifika_uyarilari"][0])

    def test_v1_sha256_ozeti_sha1_sayilmaz(self):
        # v1'de algoritma alanı yoktur; özet her zaman SHA-1 olarak okunur
        yol = self.nitelikli("v1k.udf", lambda s: ess_nitelik(
            s, v2=False, ozet=hashlib.sha256(s).digest()))
        self.assertEqual(self.arb_sonucu(yol)[0], "uyari")

    def test_v2_ve_v1_birlikte(self):
        v1 = lambda s: ess_nitelik(s, v2=False)                   # noqa: E731
        v1_yanlis = lambda s: ess_nitelik(s, v2=False, ozet=b"\x00" * 20)   # noqa: E731
        self.assertEqual(self.arb_sonucu(self.nitelikli("ikisi.udf", ess_nitelik, v1)),
                         (None, ""))
        # biri uyuşmuyorsa uyarılır
        self.assertEqual(self.arb_sonucu(self.nitelikli("biri.udf", ess_nitelik, v1_yanlis))[0],
                         "uyari")


class BozukNitelik(Temel):
    def test_cozumlenemeyen_nitelik_uyarir(self):
        bozuk = lambda s: cms.tlv(0x30, OID_V2 + cms.tlv(0x31, cms.tlv(0x04, b"xx")))  # noqa: E731
        yol = self.nitelikli("bozuk.udf", bozuk)
        duzey, aciklama = self.arb_sonucu(yol)
        self.assertEqual(duzey, "uyari")
        self.assertIn("çözümlenemedi", aciklama)
        r = b.denetle([yol, tb.veri("nusha-arb-b")])              # durmadı
        self.assertEqual(len(r["sertifika_uyarilari"]), 1)

    def test_kesik_ic_yapi_istisna_vermez(self):
        kesik = lambda s: cms.tlv(0x30, OID_V2 + cms.tlv(0x31, cms.tlv(  # noqa: E731
            0x30, cms.tlv(0x30, cms.tlv(0x30, b"\x04\x20abc")))))
        bos = lambda s: cms.tlv(0x30, OID_V2 + cms.tlv(0x31, cms.tlv(   # noqa: E731
            0x30, cms.tlv(0x30, cms.tlv(0x30, b"")))))
        for i, nit in enumerate([kesik, bos]):
            self.assertEqual(self.arb_sonucu(self.nitelikli(f"k{i}.udf", nit))[0], "uyari")

    def test_birden_fazla_nitelik_ya_da_deger(self):
        for i, nitelikler in enumerate([(ess_nitelik, ess_nitelik),
                                        (lambda s: ess_nitelik(s, ek_deger=True),)]):
            duzey, aciklama = self.arb_sonucu(self.nitelikli(f"cok{i}.udf", *nitelikler))
            self.assertEqual(duzey, "uyari")
            self.assertIn("birden fazla", aciklama)

    def test_desteklenmeyen_ozet_algoritmasi_bilgi(self):
        sha224 = bytes.fromhex("608648016503040204")
        yol = self.nitelikli("sha224.udf", lambda s: ess_nitelik(
            s, alg_oid_der=sha224, ozet=hashlib.sha224(s).digest()))
        duzey, aciklama = self.arb_sonucu(yol)
        self.assertEqual(duzey, "bilgi")
        self.assertIn("2.16.840.1.101.3.4.2.4", aciklama)


class Raporlar(Temel):
    """Uyarı kullanıcının göreceği raporlara da çıkmalı (Tk yoksa atlanır)."""

    def setUp(self):
        super().setUp()
        try:
            import uygulama
        except Exception as e:                                    # sunucuda tkinter yok
            self.skipTest(f"uygulama yüklenemedi ({type(e).__name__})")
        self.uyg = uygulama

    def test_denetim_raporunda_uyari_bolumu(self):
        yol = self.nitelikli("yanlis.udf", lambda s: ess_nitelik(s, ozet=b"\x00" * 32))
        r = b.denetle([yol, tb.veri("nusha-arb-b")])
        rapor = self.uyg.denetim_raporu(r)
        self.assertIn("UYARILAR", rapor)
        self.assertEqual(rapor.count(r["sertifika_uyarilari"][0]), 1)    # tekrar yok
        self.assertIn(self.uyg.SERTIFIKA_UYARI_ETIKETI, rapor)
        self.assertIn(ARB, self.uyg.sertifika_uyari_satiri(r["imzacilar"]))
        self.assertIn("UYARILAR", self.uyg.tek_dosya_raporu(b.incele_tek(yol)))

    def test_uyari_yoksa_bolum_yok(self):
        r = b.denetle([tb.veri("nusha-arb-a"), tb.veri("nusha-arb-b")])
        rapor = self.uyg.denetim_raporu(r)
        self.assertNotIn("UYARILAR", rapor)
        self.assertIn("BİLGİ NOTLARI", rapor)
        self.assertEqual(self.uyg.sertifika_uyari_satiri(r["imzacilar"]), "")


if __name__ == "__main__":
    unittest.main()
