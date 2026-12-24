-- Two shipped framework packs gain what their official sources published after the pack was written.
--
-- KVKK: the four principle decisions the Personal Data Protection Board published in the Official
-- Gazette in 2026 (2026/266 with its extended deadline, 2026/921, 2026/1301 and 2026/2035).
-- Workspaces that use the pack get them as new requirements without a control: no existing mapping,
-- evidence or answer changes. They carry the time they were added, so earlier days, and an audit
-- whose period has ended, read as they did.
--
-- FedRAMP: the later date from which holders of a Rev5 certification follow the CCM, CDS, CPO and
-- SDR rules, next to the date for 20x.
--
-- Only unchanged shipped copies are updated (matching origin and digest); custom packs and any
-- other copy stay as they are.

-- NULL on a requirement recorded with its pack. A requirement a later release added carries the time,
-- and does not exist for the days before.
ALTER TABLE framework_pack_requirements ADD COLUMN IF NOT EXISTS added_at timestamptz;

-- Positions are unique at every moment, so the requirements after the new ones step aside first.
UPDATE framework_pack_requirements AS req
SET position = req.position + 1000
FROM framework_packs AS pack
WHERE (req.workspace_id, req.pack_id) = (pack.workspace_id, pack.id)
  AND req.position >= 56
  AND pack.origin = 'shipped' AND pack.framework = 'tr-kvkk' AND pack.edition = '6698-2024'
  AND pack.content_digest = 'b2068093c4b059f76a521f0e5187f936023eb73e9543a7506cfb1ff68bb92595';

UPDATE framework_pack_requirements AS req
SET position = req.position - 1000 + 4
FROM framework_packs AS pack
WHERE (req.workspace_id, req.pack_id) = (pack.workspace_id, pack.id)
  AND req.position >= 1000
  AND pack.origin = 'shipped' AND pack.framework = 'tr-kvkk' AND pack.edition = '6698-2024'
  AND pack.content_digest = 'b2068093c4b059f76a521f0e5187f936023eb73e9543a7506cfb1ff68bb92595';

INSERT INTO framework_pack_requirements
    (workspace_id, pack_id, position, identifier, title, parent_identifier, description, added_at)
SELECT pack.workspace_id, pack.id, added.position, added.identifier, added.title, added.parent,
       added.description, now()
FROM framework_packs AS pack
CROSS JOIN (
    VALUES
        (
            56,
            'KK-2026-266',
            'Sadakat Kart Üyeliği Bulunan Bir Kişinin Cep Telefonu Numarasının veya Sadakat Kart Numarasının Üçüncü Bir Kişi Tarafından Alışveriş Esnasında Kullanılması',
            'S6',
            '11.02.2026 tarihli ve 2026/266 sayılı İlke Kararı (Resmî Gazete 28.02.2026, 33182): […] ilgili kişiye ait cep telefonu numarasının veya sadakat kart numarasının ilgili kişinin bilgisi ve rızası dışında üçüncü bir kişi tarafından alışveriş esnasında kasadaki görevliye bildirilmesi suretiyle sadakat kart üzerinden alışveriş işleminin yapılabilmesine imkân sağlayan uygulamaya son verilmesine, […] Kanun’un 12’nci maddesinde düzenlenen gerekli teknik ve idari tedbirlerin veri sorumlularınca alınması gerektiğine, […] alışveriş işleminin ilgili kişinin bilgisi ve rızası dahilinde gerçekleştiğini doğrulamak amacıyla […] SMS yoluyla gönderilen tek kullanımlık doğrulama kodunun kasa görevlisine bildirilmesi: mobil uygulama/ internet sitesi üzerinden sağlanan barkodun/ QR kodun kasada okutulması; fiziki sadakat kartın kasada ibrazı/ okutulması; sadakat kart şifresinin kasada işlem cihazına girilmesi; […] vb. yöntemler kullanılmak suretiyle veri sorumluları tarafından doğrulama mekanizmalarının oluşturulması gerektiğine […] karar verilmiştir. 22.07.2026 tarihli ve 2026/1491 sayılı Karar (Resmî Gazete 13.08.2026, 33339): […] bahse konu İlke Kararına uyum süresinin 28.02.2027 tarihine kadar uzatılmasına […] karar verilmiştir.'
        ),
        (
            57,
            'KK-2026-921',
            'Mesai Takibi Amacıyla Biyometrik Veri İşlenmesi',
            'S6',
            '29.04.2026 tarihli ve 2026/921 sayılı İlke Kararı (Resmî Gazete 02.06.2026, 33268): […] mesai takibi amacıyla biyometrik veri işlenmesinin Kanun’un 6’ncı maddesinde yer alan işleme şartlarından herhangi birine dayanılmaksızın gerçekleştirildiği, geçerli bir açık rıza bulunsa dahi söz konusu işleme faaliyetinin Kanun’un 4’üncü maddesinde yer alan genel ilkeler kapsamında ölçülülük kriterini sağlamayacağı, bu nedenle mesai takibinin biyometrik tanımlama sistemleri yerine şifreli kart veya PIN tabanlı sistemler, geleneksel imza ve kâğıt bazlı devam çizelgeleri, RFID/NFC kimlik kartları ya da denetçi gözetiminde elle giriş gibi alternatif yollar ile sağlanması gerektiği […] yukarıda belirtilen hususların, Kanun’un 12’nci maddesinin birinci fıkrası uyarınca kişisel verilerin hukuka uygun işlenmesini teminen veri sorumluları tarafından alınması gereken idari ve teknik tedbirlerden olduğu […]'
        ),
        (
            58,
            'KK-2026-1301',
            'Kamu Tüzel Kişiliğini Haiz Veri Sorumluları Tarafından Kişisel Verilerin İnternet Ortamında Paylaşılması',
            'S6',
            '01.07.2026 tarihli ve 2026/1301 sayılı İlke Kararı (Resmî Gazete 28.07.2026, 33323): […] İnternet ortamında kişisel verilerin paylaşılmasının, 6698 sayılı Kanun’un 5’inci maddesinde; özel nitelikli kişisel veriler bakımından ise 6’ncı maddesinde yer verilen geçerli bir kişisel veri işleme şartına veya şartlarına dayanması gerektiği, […] amacın gerçekleşmesini sağlayacak minimum düzeyde kişisel veri paylaşılması, […] gerekli imha, maskeleme ve benzeri önlemlerin veri sorumluları tarafından alınmasının önem arz ettiği, […] ilgili süreler sonunda paylaşımlara son verilmesi adına gerekli iş ve işlemlerin veri sorumlularınca tesis edilmesinin gerektiği, […] Mevcut durumda internet ortamında paylaşılan kişisel verilerin veri sorumluları tarafından ivedilikle gözden geçirilerek geçerli bir işleme şartına dayanmayan, genel ilkelere uygunluk arz etmeyen paylaşımların internet ortamından kaldırılması veya bunlar üzerinde maskeleme ve benzeri düzenlemelerin yapılması; […] eğitim ve farkındalık çalışmalarının veri sorumluları tarafından yürütülmesi gerektiği, […] kurum içi veya kurumlar arası yazışmalar, e-posta iletileri, duyurular, kurum içinde kullanılan kapalı elektronik ortamlar, pano ve ilan tahtası gibi vasıtalarla yapılan kişisel veri paylaşımları kapsamında da bu hususlara riayet edilmesi gerektiği […]'
        ),
        (
            59,
            'KK-2026-2035',
            'İşverenler Tarafından Çalışanlara Tahsis Edilen Kurumsal E-Posta Hesapları ve İşin Yürütülmesi Amacıyla Kullanılan İletişim Kanallarının Denetlenmesi',
            'S6',
            '16.09.2026 tarihli ve 2026/2035 sayılı İlke Kararı (Resmî Gazete 08.10.2026, 33394): […] 6. İşveren tarafından yapılacak aydınlatmanın, soyut ve genel bir ifadenin ötesine geçerek; kişisel veri işleme faaliyetinin hukuki sebebini, amacını, kapsamını, denetimin trafik/log kayıtlarının incelenmesiyle mi yoksa içerik denetimiyle mi yürütüleceğini, içeriğe hangi hallerde erişilebileceğini, verilerin saklama süresini ve ilgili kişinin 6698 sayılı Kanun’un 11’inci maddesi kapsamındaki haklarını açık, anlaşılır ve somut biçimde içermesi gerektiği, […] 10. Denetimde kademeliliğin esas olduğu; […] 11. […] içerik denetimine yalnızca somut şüphe bulunan hallerde ve iddiayla sınırlı olacak biçimde başvurulması, […] 13. Çalışanın önceden bilgilendirilmediği gizli izleme yöntemleri ile çalışanın tüm işlemlerini ayrım gözetmeksizin kaydeden araçlar aracılığıyla yürütülen denetimin hukuka aykırı sayılacağı; […] 14. […] verilere erişimin, yalnızca bu görevle yetkilendirilmiş sınırlı bir personelle sınırlandırılması, erişim yetkisinin görev tanımlarıyla belirlenmesi, erişim kayıtlarının tutulması ve verilere erişen kişilerin gizlilik yükümlülüğü altına alınması gerektiği, 15. […] kural olarak ilgili hesabın çalışanın aktif kullanımına ve hesaba yeni erişimlere kapatılması, […] ve hukuki dayanağı kalmayan kişisel verilerin imha edilmesi gerektiği; bununla birlikte iş sürekliliğinin sağlanması, kurumsal iletişimin aksamaması, hukuki uyuşmazlıklarda savunma hakkının kullanılabilmesi veya ilgili mevzuattan kaynaklanan yükümlülüklerin yerine getirilmesi amacıyla, kurumsal e-posta hesabına ilişkin sınırlı, süreli, erişim yetkileri belirlenmiş ve kayıt altına alınmış yönlendirme, otomatik cevap, arşivleme veya muhafaza uygulamalarının somut olayın koşullarına göre değerlendirilebileceği […]'
        )
) AS added(position, identifier, title, parent, description)
WHERE pack.origin = 'shipped' AND pack.framework = 'tr-kvkk' AND pack.edition = '6698-2024'
  AND pack.content_digest = 'b2068093c4b059f76a521f0e5187f936023eb73e9543a7506cfb1ff68bb92595';

UPDATE framework_packs AS pack
SET source_note =
        'Identifiers and headings name the operative articles of Law No. 6698 (as amended by Law No. 7499) and of its binding regulations, communiqués and Board decisions (2018/10, 2019/10, 2019/271, 2024/959, 2025/1572, 2025/2393, 2026/266, 2026/347, 2026/921, 2026/1301, 2026/1491, 2026/2035), grouped into project-defined sections S1 to S8. English headings are taken from the Personal Data Protection Authority’s official English translations on kvkk.gov.tr: Law No. 6698 (https://www.kvkk.gov.tr/Icerik/6649/Personal-Data-Protection-Law), By-Law on Erasure, Destruction or Anonymization of Personal Data (https://www.kvkk.gov.tr/Icerik/6636/By-Law-on-Erasure-Destruction-or-Anonymization-of-Personal-Data), By-Law on the Procedures and Principles for the Transfer of Personal Data Abroad (https://www.kvkk.gov.tr/Icerik/7996/-The-Procedures-And-Principles-For-The-Transfer-Of-Personal-Data-Abroad), Communiqué on the Obligation to Inform (https://www.kvkk.gov.tr/Icerik/6637/Communique-On-Principles-And-Procedures-To-Be-Followed-In-Fullfillment-Of-The-Obligation-To-Inform), By-Law on Data Controllers Registry (https://www.kvkk.gov.tr/Icerik/6635/By-Law-On-Data-Controllers-Registry), Board Decision No. 2019/10 (https://www.kvkk.gov.tr/Icerik/6647/The-Board-Decision-No-2019-10-of-24-01-2019-about-Procedures-and-Principles-of-Personal-Data-Breach-Notification-) and Board Decision No. 2019/271 (https://www.kvkk.gov.tr/Icerik/6599/Board-Decision-on-Minimum-Elements-that-Should-be-Included-in-the-Communication-of-the-breach-by-the-Data-Controller-to-the-Data-Subject). Where none exists (Board Decision No. 2018/10, https://www.kvkk.gov.tr/Icerik/4110/2018-10, and the 2026 decisions), the official Turkish headings are used. The authoritative Turkish texts are on mevzuat.gov.tr, resmigazete.gov.tr and kvkk.gov.tr. Descriptions carry the article text from these sources (Turkish for 2018/10 and the 2026 decisions); long provisions are shortened and marked “[…]”.',
    content_digest = '3c3ce0e90c8a19b5bb0b0635f89a1b3b971decc63903b2139a3853eaa75864b9'
WHERE pack.origin = 'shipped' AND pack.framework = 'tr-kvkk' AND pack.edition = '6698-2024'
  AND pack.content_digest = 'b2068093c4b059f76a521f0e5187f936023eb73e9543a7506cfb1ff68bb92595';

-- The rules that apply to Rev5 only (CDS-CSF-TCM, CPO-CSF-CPM, SDR-CSF-CTF) lose the date for 20x.
UPDATE framework_pack_requirements AS req
SET details = CASE
        WHEN req.identifier IN ('CDS-CSF-TCM', 'CPO-CSF-CPM', 'SDR-CSF-CTF')
            THEN req.details - 'appliesFrom'
        ELSE req.details
    END || jsonb_build_object('appliesFromRev5', dated.applies_from)
FROM framework_packs AS pack
CROSS JOIN (
    VALUES
        (
            'CCM-AGM-ROR',
            '2027-04-02'
        ),
        (
            'CCM-AGM-CSC',
            '2027-04-02'
        ),
        (
            'CCM-OCR-AVL',
            '2027-04-02'
        ),
        (
            'CCM-OCR-NRD',
            '2027-04-02'
        ),
        (
            'CCM-OCR-FBM',
            '2027-04-02'
        ),
        (
            'CCM-OCR-AFS',
            '2027-04-02'
        ),
        (
            'CCM-OCR-LSI',
            '2027-04-02'
        ),
        (
            'CCM-OCR-SOR',
            '2027-04-02'
        ),
        (
            'CCM-OCR-RPS',
            '2027-04-02'
        ),
        (
            'CCM-QTR-MTG',
            '2027-04-02'
        ),
        (
            'CCM-QTR-REG',
            '2027-04-02'
        ),
        (
            'CCM-QTR-NRD',
            '2027-04-02'
        ),
        (
            'CCM-QTR-NID',
            '2027-04-02'
        ),
        (
            'CCM-QTR-SAR',
            '2027-04-02'
        ),
        (
            'CCM-QTR-ACT',
            '2027-04-02'
        ),
        (
            'CCM-QTR-RTR',
            '2027-04-02'
        ),
        (
            'CCM-QTR-RTP',
            '2027-04-02'
        ),
        (
            'CCM-QTR-SRR',
            '2027-04-02'
        ),
        (
            'CCM-QTR-SCR',
            '2027-04-02'
        ),
        (
            'CDS-CSO-PUB',
            '2027-08-01'
        ),
        (
            'CDS-CSO-SVC',
            '2027-08-01'
        ),
        (
            'CDS-CSO-FID',
            '2027-08-01'
        ),
        (
            'CDS-CSO-FRC',
            '2027-08-01'
        ),
        (
            'CDS-CSO-AVR',
            '2027-08-01'
        ),
        (
            'CDS-CSO-UTC',
            '2027-08-01'
        ),
        (
            'CDS-CSO-CBF',
            '2027-08-01'
        ),
        (
            'CDS-CSO-RIS',
            '2027-08-01'
        ),
        (
            'CDS-CSO-IRP',
            '2027-08-01'
        ),
        (
            'CDS-CSO-HAD',
            '2027-08-01'
        ),
        (
            'CDS-CSO-PSM',
            '2027-08-01'
        ),
        (
            'CDS-CSO-RPS',
            '2027-08-01'
        ),
        (
            'CDS-TRC-USH',
            '2027-08-01'
        ),
        (
            'CDS-TRC-PAC',
            '2027-08-01'
        ),
        (
            'CDS-TRC-AAI',
            '2027-08-01'
        ),
        (
            'CDS-TRC-ACL',
            '2027-08-01'
        ),
        (
            'CDS-TRC-NDA',
            '2027-08-01'
        ),
        (
            'CDS-TRC-HMR',
            '2027-08-01'
        ),
        (
            'CDS-TRC-SSM',
            '2027-08-01'
        ),
        (
            'CDS-TRC-NAA',
            '2027-08-01'
        ),
        (
            'CDS-UTC-AGA',
            '2027-08-01'
        ),
        (
            'CDS-CSF-TCM',
            '2027-08-01'
        ),
        (
            'CPO-CSO-OVR',
            '2027-07-01'
        ),
        (
            'CPO-CSO-MTD',
            '2027-07-01'
        ),
        (
            'CPO-CSO-OSA',
            '2027-07-01'
        ),
        (
            'CPO-CSF-CPM',
            '2027-07-01'
        ),
        (
            'SDR-CSO-FRR',
            '2027-08-01'
        ),
        (
            'SDR-CSO-MTD',
            '2027-08-01'
        ),
        (
            'SDR-CSF-CTF',
            '2027-08-01'
        )
) AS dated(identifier, applies_from)
WHERE (req.workspace_id, req.pack_id) = (pack.workspace_id, pack.id)
  AND req.identifier = dated.identifier
  AND pack.origin = 'shipped' AND pack.framework = 'fedramp' AND pack.edition = 'cr26-v33'
  AND pack.content_digest = '212c6b5ad55e6adf06b8323e0d7bcf2f27c37ca1d661d90a8928d8a5a2d0284f';

UPDATE framework_packs AS pack
SET source_note =
        'Identifiers, titles, roles, certification classes, and effective dates follow the official U.S. General Services Administration (GSA) FedRAMP Consolidated Rules for 2026 dataset (fedramp-consolidated-rules.json, CR26 Version 33, updated December 3, 2026, from https://www.fedramp.gov/2026/ and https://github.com/FedRAMP/rules). Covers all 46 active FedRAMP 20x Key Security Indicators (KSI across 10 thematic areas) and all 243 active FedRAMP Rules (FRR across 17 rule domains, including all 31 class-varying rules whose statements are defined under varies_by_class): 289 mappable FedRAMP requirements (318 entries including section and domain headers), with per-rule varies_by_class.applicable overrides and non-CSO subset applicability resolved per the FedRAMP/rules README. Each indicator and rule carries its statement from the same dataset as its description, with any listed items numbered; where a rule''s statement differs by class, the description says which class each wording applies to. Underlying NIST SP 800-53 Rev. 5 baseline controls (155 Class B/Low, 322 Class C/Moderate, 409 Class D/High) are maintained separately in the NIST SP 800-53 Rev. 5 framework rather than duplicated here. A rule’s appliesFrom is the date holders of a certification must follow it. Where that date is later for holders of a Rev5 certification than for 20x (CCM, CDS, CPO, SDR), appliesFromRev5 gives it; new Rev5 certifications follow every rule from January 1, 2027 at the latest.',
    content_digest = '6136a3729886a10c3bf9b0266254a564cb18636c8760f458a4257a4b4572a243'
WHERE pack.origin = 'shipped' AND pack.framework = 'fedramp' AND pack.edition = 'cr26-v33'
  AND pack.content_digest = '212c6b5ad55e6adf06b8323e0d7bcf2f27c37ca1d661d90a8928d8a5a2d0284f';
