//! The look of a small page the server answers a browser with itself, outside the web app: the
//! page a provider's consent returns to and the one that confirms a sign-in the company's
//! identity provider started. It loads nothing and runs no script.

/// The page's whole policy: its own inline style, a form to this origin, and nothing else.
pub const CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/// The page is one `main` card: `p.product`, `h1`, `p` and a `form` with one button and a way back.
pub const STYLE: &str = "\
:root{color-scheme:light dark}\
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;box-sizing:border-box;\
font:15px/1.5 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;background:#f7f7f5;color:#1c1c1a}\
main{width:100%;max-width:28rem;background:#fff;border:1px solid #e3e3df;border-radius:12px;padding:28px;box-sizing:border-box}\
p.product{margin:0 0 20px;font-size:13px;color:#6b6b66}\
h1{margin:0 0 8px;font-size:20px;line-height:1.3;font-weight:600}\
p{margin:0 0 12px;overflow-wrap:anywhere}\
p.why{font-size:13px;color:#6b6b66}\
form{margin:20px 0 0;display:flex;flex-wrap:wrap;gap:8px 16px;align-items:center}\
button,form a{box-sizing:border-box;min-height:44px;padding:10px 16px;border-radius:999px}\
form a{padding-inline:8px;margin-inline-start:-8px}\
button{font:inherit;font-weight:600;border:0;background:#5148d8;color:#fff;cursor:pointer;overflow-wrap:anywhere}\
a{color:inherit;text-decoration:none}\
form a:hover{background:#f0f0ed}\
button:focus-visible,a:focus-visible{outline:2px solid #5148d8;outline-offset:2px}\
@media (width < 30rem){button,form a{width:100%;margin:0;text-align:center}}\
@media (prefers-color-scheme:dark){\
body{background:#141413;color:#ededea}\
main{background:#1e1e1c;border-color:#33332f}\
p.product,p.why{color:#a3a39c}\
form a:hover{background:#2b2b28}\
button:focus-visible,a:focus-visible{outline-color:#a5a0ff}}";
