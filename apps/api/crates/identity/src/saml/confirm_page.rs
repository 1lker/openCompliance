//! The page that asks before a sign-in the company's identity provider started. The server
//! answers the provider's form with it, before the web app has loaded, so it carries its own words
//! in the app's nine languages.
use axum::{
    http::{HeaderMap, header},
    response::{Html, IntoResponse, Response},
};
use open_compliance_core::server_page::{CSP, STYLE};

/// The page's words in one language. `sent` holds `{email}` where the address goes.
struct Words {
    language: &'static str,
    title: &'static str,
    sent: &'static str,
    proceed: &'static str,
    cancel: &'static str,
}

const ENGLISH: Words = Words {
    language: "en",
    title: "Confirm sign-in",
    sent: "Your company's sign-in service sent you here as {email}.",
    proceed: "Continue",
    cancel: "Cancel",
};

const OTHERS: [Words; 8] = [
    Words {
        language: "de",
        title: "Anmeldung bestätigen",
        sent: "Der Anmeldedienst Ihres Unternehmens hat Sie als {email} hierher geleitet.",
        proceed: "Fortfahren",
        cancel: "Abbrechen",
    },
    Words {
        language: "es",
        title: "Confirmar el inicio de sesión",
        sent: "El servicio de inicio de sesión de su empresa le ha enviado aquí como {email}.",
        proceed: "Continuar",
        cancel: "Cancelar",
    },
    Words {
        language: "fr",
        title: "Confirmer la connexion",
        sent: "Le service de connexion de votre entreprise vous a envoyé ici en tant que {email}.",
        proceed: "Continuer",
        cancel: "Annuler",
    },
    Words {
        language: "it",
        title: "Confermare l’accesso",
        sent: "Il servizio di accesso aziendale ha aperto questa pagina per {email}.",
        proceed: "Continua",
        cancel: "Annulla",
    },
    Words {
        language: "ja",
        title: "サインインの確認",
        sent: "会社のサインインサービスから{email}として移動してきました。",
        proceed: "続行",
        cancel: "キャンセル",
    },
    Words {
        language: "nl",
        title: "Inloggen bevestigen",
        sent: "De inlogdienst van je bedrijf heeft je hierheen gestuurd als {email}.",
        proceed: "Doorgaan",
        cancel: "Annuleren",
    },
    Words {
        language: "pt-BR",
        title: "Confirmar a entrada",
        sent: "O serviço de acesso da sua empresa enviou você para cá como {email}.",
        proceed: "Continuar",
        cancel: "Cancelar",
    },
    Words {
        language: "tr",
        title: "Girişi onaylayın",
        sent: "Şirketinizin giriş hizmeti sizi {email} olarak buraya yönlendirdi.",
        proceed: "Devam et",
        cancel: "İptal",
    },
];

/// The words for the language the browser asks for first among the app's nine, or English. The
/// choice a member made in the app is kept in their browser, where this page cannot read it.
fn words(headers: &HeaderMap) -> &'static Words {
    let asked = headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    let mut best: Option<(f32, &'static Words)> = None;
    for entry in asked.split(',') {
        let (tag, weight) = entry.split_once(";q=").unwrap_or((entry, "1"));
        let weight = weight.trim().parse::<f32>().unwrap_or(0.0);
        let primary = tag.trim().split('-').next().unwrap_or_default();
        let Some(words) = std::iter::once(&ENGLISH).chain(&OTHERS).find(|words| {
            let ours = words.language.split('-').next().unwrap_or_default();
            ours.eq_ignore_ascii_case(primary)
        }) else {
            continue;
        };
        if weight > 0.0 && best.is_none_or(|(kept, _)| weight > kept) {
            best = Some((weight, words));
        }
    }
    best.map_or(&ENGLISH, |(_, words)| words)
}

/// The page for `email`, with the provider's answer to post back. `encoded` must have decoded as
/// base64, which is safe in a quoted attribute; the address is escaped here.
pub(super) fn response(headers: &HeaderMap, email: &str, encoded: &str) -> Response {
    let Words {
        language,
        title,
        sent,
        proceed,
        cancel,
    } = words(headers);
    let address = email
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let sent = sent.replace("{email}", &address);
    let page = format!(
        r#"<!doctype html>
<html lang="{language}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title}</title>
  <style>{STYLE}</style>
</head>
<body>
  <main>
    <p class="product">Open Compliance</p>
    <h1>{title}</h1>
    <p>{sent}</p>
    <form method="post">
      <input type="hidden" name="SAMLResponse" value="{encoded}">
      <button name="confirm" value="yes">{proceed}</button>
      <a href="/">{cancel}</a>
    </form>
  </main>
</body>
</html>"#
    );
    (
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::CONTENT_SECURITY_POLICY, CSP),
        ],
        Html(page),
    )
        .into_response()
}
