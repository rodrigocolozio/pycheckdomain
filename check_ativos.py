import sys
import os
import requests
from requests.packages.urllib3.exceptions import InsecureRequestWarning
requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

filename = sys.argv[1]

if not os.path.exists(filename):
    print(f"Erro: Arquivo '{filename}' não encontrado.")
    exit()

print(f"[*] Lendo subdomínios de '{filename}'...\n")

name_patterns = [
    "cf-ray",
    "cf-request-id",
    "x-cloudflare-protection",
    "x-cdn",
    "x-iinfo",
    "x-sucuri-id",
    "x-sucuri-cache",
    "x-sucuri-block",
    "x-akamai-transformed",
    "akamai-request-id",
    "x-amzn-waf-action",
    "x-amzn-requestid",
    "x-amz-cf-id",
    "x-azure-ref",
    "x-appgw-uuid",
    "x-azure-waf-info",
    "x-f5-request-id",
    "x-cnection",
    "x-barracuda-app-instance",
    "x-barracuda-request-id",
    "x-barracuda-fpc",
    "x-fortigate-request-id",
    "x-wordfence-alert-uuid",
    "x-wordfence-protection",
    "x-mod-security-err",
]

value_patterns = [
    "incapsula",
    "close",
    "cf_clearance=",
    "incap_session_",
    "visid_incap_",
    "aws-waf-token=",
    "ApplicationGatewayAffinity=",
    "ApplicationGatewayAffinityCORS=",
    "TS",
    "BIGipServer",
    "FORTIWAFSID=",
    "BNI_",
    "barra_counter_",
    "BNI_persistence=",
    "cloudflare",
    "Sucuri/Cloudproxy",
    "Sucuri",
    "Cloudproxy",
    "AkamaiGHost",
    "awselb/2.0",
    "gws",
    "GoogleFrontend",
    "openresty",
    "DataPower",
    "untraceble",
    "ModSecurity",
    "WAF"
]
lower_name_pattern = [item.lower() for item in name_patterns]
lower_value_pattern = [item.lower() for item in value_patterns]

def checking_subdomains():
    successful_domains = []
    with open(filename, 'r') as file:
     for line in file:
        subdomain = line.strip()

        if subdomain:
            url = f"https://{subdomain}"
            
            try:
                r = requests.get(url, timeout=10, verify=False, allow_redirects=True)
                code = r.status_code
                print(f'[+] {subdomain} ----- [{code}]')
                if code == 200:
                    successful_domains.append(subdomain)
            except requests.exceptions.Timeout:
                print(f"[-] TIMEOUT | {url} (Host demorou mais de 10s)")
            except requests.exceptions.ConnectionError as e:
                print(f"[-] FALHA | {url} (Erro de conexão/DNS)")
            except requests.exceptions.RequestException as e:
                print(f"[-] ERRO | {url} ({e})")

    print("\n[*] Scan concluído.")
    return successful_domains

def waf(domain_list):
        print("\n\n\nValidação de WAF:\n")
        
        for subdomain in domain_list:
            if subdomain:
                url = f'https://{subdomain}'
                waf_found = False
                try:
                    r = requests.get(url, timeout=5, verify=False, allow_redirects=True)
                    all_headers = r.headers

                    for headers_name in all_headers:
                        if headers_name.lower() in lower_name_pattern:
                            waf_found = True
                            print(f'Indício:{headers_name.lower()}')
                            break
                    for values in all_headers.values():
                        if values.lower() in lower_value_pattern:
                            waf_found = True
                            print(f'Indício: {values.lower()}')
                            break
                        
                    if waf_found:
                        print(f'[+] WAF Detectado para o host -> {url}\n')
                    else:
                        print(f'[-] Detecção WAF inconclusiva para o host -> {url}\n')
                        
                except requests.exceptions.ConnectTimeout as e:
                    print(f'Erro ao conectar em {url}: {e}')
                except requests.exceptions.RequestException as e:
                    print(f"[-] ERRO | {url} ({e})")
                    
# What I have to do?
# First of all, I have to add the "match" value of a positive WAF validation (is it Cloudflare? Is it Akamai?)
# Add the DNS checking with nslookup and then whois <IP> -----> it will show us who is behind it.


def main():
    result = checking_subdomains()
    waf(result)
    
if __name__ == "__main__":
    main()