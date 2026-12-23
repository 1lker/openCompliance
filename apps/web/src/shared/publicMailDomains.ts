/**
 * Mail services anyone can sign up to: never an organisation's own domain. The API keeps the same list
 * (`PUBLIC_MAIL_DOMAINS` in `apps/api/crates/audit/src/trust_center/extras.rs`).
 */
export const PUBLIC_MAIL_DOMAINS: ReadonlySet<string> = new Set([
  "gmail.com", "googlemail.com", "outlook.com", "outlook.de", "outlook.fr", "outlook.es", "outlook.it", "outlook.pt",
  "outlook.be", "outlook.at", "outlook.dk", "outlook.ie", "outlook.jp", "outlook.co.th", "outlook.com.br",
  "outlook.com.tr", "outlook.com.au", "hotmail.com", "hotmail.co.uk", "hotmail.fr", "hotmail.de", "hotmail.es",
  "hotmail.it", "hotmail.nl", "hotmail.be", "hotmail.se", "hotmail.no", "hotmail.dk", "hotmail.fi", "hotmail.ch",
  "hotmail.gr", "hotmail.ca", "hotmail.co.jp", "hotmail.co.th", "hotmail.com.br", "hotmail.com.tr", "hotmail.com.ar",
  "hotmail.com.au", "live.com", "windowslive.com", "live.co.uk", "live.fr", "live.de", "live.nl", "live.it",
  "live.be", "live.se", "live.no", "live.dk", "live.ca", "live.jp", "live.cn", "live.com.au", "live.com.mx",
  "live.com.pt", "msn.com", "yahoo.com", "yahoo.co.uk", "yahoo.fr", "yahoo.de", "yahoo.es", "yahoo.it", "yahoo.nl",
  "yahoo.ie", "yahoo.gr", "yahoo.se", "yahoo.pl", "yahoo.ro", "yahoo.ca", "yahoo.in", "yahoo.co.in", "yahoo.co.jp",
  "yahoo.co.id", "yahoo.co.kr", "yahoo.com.br", "yahoo.com.tr", "yahoo.com.ar", "yahoo.com.mx", "yahoo.com.au",
  "yahoo.com.hk", "yahoo.com.sg", "yahoo.com.tw", "yahoo.com.ph", "yahoo.com.vn", "ymail.com", "rocketmail.com",
  "icloud.com", "me.com", "mac.com", "aol.com", "aol.co.uk", "aol.de", "aol.fr", "aim.com", "proton.me",
  "protonmail.com", "protonmail.ch", "pm.me", "tutanota.com", "tutanota.de", "tuta.io", "tuta.com", "tutamail.com",
  "gmx.com", "gmx.net", "gmx.de", "gmx.at", "gmx.ch", "gmx.fr", "gmx.es", "gmx.co.uk", "mail.com", "email.com",
  "web.de", "t-online.de", "freenet.de", "posteo.de", "mailbox.org", "orange.fr", "wanadoo.fr", "free.fr", "sfr.fr",
  "laposte.net", "bbox.fr", "neuf.fr", "libero.it", "virgilio.it", "alice.it", "tiscali.it", "tin.it",
  "btinternet.com", "sky.com", "virginmedia.com", "talktalk.net", "ntlworld.com", "blueyonder.co.uk", "ziggo.nl",
  "kpnmail.nl", "xs4all.nl", "planet.nl", "hetnet.nl", "home.nl", "telenet.be", "skynet.be", "bluewin.ch",
  "hispeed.ch", "telefonica.net", "sapo.pt", "wp.pl", "o2.pl", "onet.pl", "interia.pl", "seznam.cz", "centrum.cz",
  "mynet.com", "uol.com.br", "bol.com.br", "terra.com.br", "ig.com.br", "yandex.com", "yandex.ru", "yandex.com.tr",
  "ya.ru", "mail.ru", "bk.ru", "inbox.ru", "list.ru", "rambler.ru", "ukr.net", "comcast.net", "verizon.net",
  "att.net", "sbcglobal.net", "cox.net", "charter.net", "bellsouth.net", "rogers.com", "shaw.ca", "bigpond.com",
  "rediffmail.com", "naver.com", "hanmail.net", "daum.net", "docomo.ne.jp", "ezweb.ne.jp", "softbank.ne.jp",
  "qq.com", "foxmail.com", "163.com", "126.com", "yeah.net", "sina.com", "sohu.com", "aliyun.com", "zoho.com",
  "fastmail.com", "fastmail.fm", "hey.com", "hushmail.com", "mailinator.com", "yopmail.com",
]);
