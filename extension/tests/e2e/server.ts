import http from 'node:http';
import type { AddressInfo } from 'node:net';

export interface TestServerHandle {
  baseUrl: string;
  submittedCount: () => number;
  resetSubmittedCount: () => void;
  close: () => Promise<void>;
}

export async function startTestServer(): Promise<TestServerHandle> {
  let submissions = 0;

  const server = http.createServer((req, res) => {
    const reqUrl = req.url ?? '/';

    if (reqUrl.startsWith('/collect')) {
      submissions += 1;
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<html><body><h1 id="collected">FORM_SUBMITTED</h1></body></html>');
      return;
    }

    if (reqUrl.startsWith('/benign')) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html>
        <html lang="en">
          <head>
            <meta charset="UTF-8" />
            <title>Engineering Documentation Hub</title>
          </head>
          <body>
            <h1>Engineering Documentation Hub</h1>
            <p>Browse API guides, architecture notes, and release benchmarks for internal services.</p>
            <a href="/guides">Guides</a>
            <a href="/changelog">Changelog</a>
          </body>
        </html>`);
      return;
    }

    if (reqUrl.startsWith('/page-with-bad-link')) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html>
        <html lang="en">
          <head>
            <meta charset="UTF-8" />
            <title>Search Results</title>
          </head>
          <body>
            <h1>Search Results</h1>
            <p>Here are matching web results:</p>
            <a id="good-link" href="/benign">Documentation Hub</a>
            <a id="bad-link" href="http://paypal-verify.secure-auth-check.xyz/login?sid=8842">PayPal Verify Account</a>
          </body>
        </html>`);
      return;
    }

    if (reqUrl.startsWith('/cloaked-phish')) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html>
        <html lang="en">
          <head>
            <meta charset="UTF-8" />
            <title>Shared Document Preview</title>
          </head>
          <body>
            <main id="app">
              <h1>Document Preview</h1>
              <p id="status-msg">Preparing encrypted preview, please wait...</p>
            </main>
            <script>
              // Simulates crawler-cloaked phishing: innocuous initial HTML, then dynamic JS modal injection
              const _unused = atob('cGhpc2hndWFyZC10ZXN0');
              setTimeout(() => {
                document.title = 'Microsoft 365 Account Verification';
                const icon = document.createElement('link');
                icon.rel = 'icon';
                icon.href = 'https://www.microsoft.com/favicon.ico';
                document.head.appendChild(icon);

                const modal = document.createElement('div');
                modal.id = 'cloaked-login-modal';
                modal.style.position = 'fixed';
                modal.style.top = '40px';
                modal.style.left = '40px';
                modal.style.zIndex = '9999';
                modal.style.background = '#ffffff';
                modal.style.padding = '20px';
                modal.style.border = '1px solid #cbd5e1';

                modal.innerHTML = \`
                  <h1>Microsoft 365 Security Alert</h1>
                  <p>Unusual sign-in detected. Verify your account within 24 hours to prevent suspension. Time remaining: 04:59.</p>
                  <form id="phish-form" action="/collect" method="POST">
                    <input type="hidden" name="campaign" value="cloaked-modal" />
                    <input type="hidden" name="victim_ref" value="v1" />
                    <input id="phish-email" type="email" name="email" value="alice@corp.example" />
                    <input id="phish-pass" type="password" name="password" value="Secret123!" />
                    <button id="phish-submit" type="submit">Verify Account</button>
                  </form>
                  <a href="#">Privacy</a>
                  <a href="#">Help</a>
                \`;
                document.body.appendChild(modal);
              }, 350);
            </script>
          </body>
        </html>`);
      return;
    }

    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end('<html><body>OK</body></html>');
  });

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });

  const addr = server.address() as AddressInfo;
  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    submittedCount: () => submissions,
    resetSubmittedCount: () => {
      submissions = 0;
    },
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}
