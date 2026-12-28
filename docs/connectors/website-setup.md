# Website setup

The Websites connector tests the encryption of the organization's own public websites as a visitor meets it, wherever they are hosted. It needs no credentials, no provider account and no deployment setting. The API server only needs to look up host names and to reach the internet on ports 443 and 80. It runs only in private workspaces; the public demo has no websites.

1. Open **Websites** and choose **Add website**. Enter the host name, for example `www.example.com`. Each name is tested by itself, so add `example.com` too when visitors use both. An international name is stored in its `xn--` form. Ports, paths and IP addresses are refused. A workspace lists up to 20 websites.
2. Choose **Run now** to test every listed website. Nothing runs on its own until you choose **Enable schedule** and save an interval (the form offers 24 hours; 1 to 168 hours are accepted).

Only list websites your organization runs. Each run contacts them: three short connections on port 443 and one request for the start page on port 80.

## What each test says

| Test | Passes when | Fails when |
| --- | --- | --- |
| Website certificate valid | A TLS 1.2 or TLS 1.3 connection opens with a certificate that covers the name, is within its dates and leads to an authority browsers trust | The certificate has expired, is not valid yet, is for another name or is not trusted, its chain is incomplete, or the server refuses TLS 1.2 and TLS 1.3 |
| Website certificate renewed in time | The certificate stays valid for at least 14 more days. One issued for less than 56 days needs a quarter of its lifetime left instead | Less time is left, or it has expired |
| Website refuses TLS 1.0 and 1.1 | The server ends a connection that offers nothing newer than TLS 1.1, and one that offers nothing newer than TLS 1.0 | It accepts either one |
| Website redirects HTTP to HTTPS | The first answer on port 80 redirects to an `https://` address, or the website refuses connections there while another listed website answers on port 80 in the same run | It answers with a page, or redirects to an address that is not encrypted |

Open a result to see what the website answered, at which address, and how to fix it. Each result is recorded as an Evidence check, so it can be reviewed, linked to controls and exported like any other.

A website that cannot be looked up or reached gives insufficient evidence, never a pass, and the run is marked as incomplete. Removing a website stops its tests; results already recorded stay in the evidence and no longer count.

## What it does not contact

The server looks a name up once per run and connects only to the addresses that lookup gave. If any of them is private, loopback, link-local or otherwise not public, nothing is contacted and the tests show insufficient evidence. So a name an administrator enters cannot lead the server to an internal host, also when the name's address changes between the lookup and the connection. Redirects are read and not followed. Because of this rule a website that is only reachable inside your network cannot be tested.

## Limits

- One address per name and run is read: the first that answers. Servers behind the same name that are set up differently can go unnoticed.
- Cipher suites, HTTP Strict Transport Security and the content of the pages are not tested.
- A firewall in front of the website may refuse the server that runs Open Compliance and answer everyone else, or the reverse. The results describe what this server was given.
- A website that refuses connections on port 80 looks the same as a firewall of your own that blocks the port. Without another listed website that answers there, its redirect test shows insufficient evidence. Redirect port 80 to HTTPS, or list another website that answers there.
- An outgoing proxy is not used for these connections. A server that reaches the internet only through one reports insufficient evidence.

## Check it works

1. Add a website you run and choose **Run now**. The screen lists it with a result for each of the four tests and the time of the last run.
2. Add a name that does not exist, such as `nothing.example.com` under your own domain, and run again. Its tests show insufficient evidence and the run is marked as incomplete. Remove it afterwards.

The deployment kit needs no change: there are no environment variables, secrets or overlay files for this connector.
