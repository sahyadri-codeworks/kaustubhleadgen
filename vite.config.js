import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import https from 'https'
import dns from 'dns'
import { promisify } from 'util'

const resolveTxt = promisify(dns.resolveTxt)
const resolve4 = promisify(dns.resolve4)

function osintPlugin() {
  return {
    name: 'osint-api',
    configureServer(server) {
      server.middlewares.use('/api/osint', async (req, res, next) => {
        const url = new URL(req.url, `http://${req.headers.host}`);
        const domain = url.searchParams.get('domain');
        
        if (!domain) {
          res.statusCode = 400;
          return res.end(JSON.stringify({ error: 'Domain required' }));
        }

        res.setHeader('Content-Type', 'application/json');

        const results = {
          domain,
          ipDetails: [],
          securityTxtFound: false,
          missingDMARC: true,
          missingSPF: true,
          bountyPlatform: null,
          vulnerabilities: []
        };

        try {
          // 1. IP Resolution
          try {
            const ips = await resolve4(domain);
            results.ipDetails = ips;
          } catch(e) {}

          // 2. DNS TXT records (SPF, Bounty checks)
          try {
            const txtRecords = await resolveTxt(domain);
            const flatTxt = txtRecords.flat();
            for (const record of flatTxt) {
              if (record.includes('v=spf1')) {
                results.missingSPF = false;
                if (record.includes('~all') || record.includes('?all')) {
                  results.vulnerabilities.push('Weak SPF Record Configuration (Spoofing Possible)');
                }
              }
              if (record.includes('h1-domain-verification') || record.includes('hackerone')) {
                results.bountyPlatform = 'HackerOne';
              } else if (record.includes('bugcrowd')) {
                results.bountyPlatform = 'Bugcrowd';
              } else if (record.includes('intigriti')) {
                results.bountyPlatform = 'Intigriti';
              }
            }
          } catch(e) {}

          // 3. DMARC Check
          try {
            const dmarcRecords = await resolveTxt(`_dmarc.${domain}`);
            const flatDmarc = dmarcRecords.flat();
            if (flatDmarc.some(r => r.includes('v=DMARC1'))) {
              results.missingDMARC = false;
            }
          } catch(e) {
            results.vulnerabilities.push('Missing DMARC Policy (High Spoofing Risk)');
          }

          // 4. Security.txt HTTPS probe
          try {
            const secTxtContent = await new Promise((resolve, reject) => {
              const reqq = https.get(`https://${domain}/.well-known/security.txt`, { timeout: 4000 }, (resp) => {
                let data = '';
                resp.on('data', chunk => data += chunk);
                resp.on('end', () => resolve({ status: resp.statusCode, data }));
              });
              reqq.on('error', () => resolve(null));
              reqq.on('timeout', () => { reqq.destroy(); resolve(null); });
            });

            if (secTxtContent && (secTxtContent.status === 200) && secTxtContent.data.includes('Contact')) {
              results.securityTxtFound = true;
            } else if (secTxtContent && (secTxtContent.status === 301 || secTxtContent.status === 302)) {
               // A redirect means it might exist but we didn't follow it. Consider it found for OSINT heuristic.
               results.securityTxtFound = true;
            } else {
               results.vulnerabilities.push('Missing RFC 9116 security.txt disclosure file');
            }
          } catch(e) {}

          res.end(JSON.stringify(results));
        } catch (error) {
          res.statusCode = 500;
          res.end(JSON.stringify({ error: error.message }));
        }
      });
    }
  }
}

// https://vite.dev/config/
export default defineConfig({
  plugins: [react(), osintPlugin()],
})
