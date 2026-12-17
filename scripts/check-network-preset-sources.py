#!/usr/bin/env python3
"""Checks the network presets of presets/aws.infra and presets/gcp.infra (stage N2) against
the vendor pages they cite. See presets/SOURCES.md.

    python3 -I scripts/check-network-preset-sources.py [--pages DIR] [--emit DIR]

It fetches each page once into DIR (default: a folder in the system temp directory; delete the
folder to fetch again), strips tags, collapses whitespace, and then checks that

- every quote is a verbatim substring of its page,
- every `sla` value appears as `<value>%` inside its quote,
- every constraint (`type`, `in`, `partOf`) of a preset in ROWS has a quote that backs it,
- the preset file states exactly the `extends`, `sla`, `type`, `in`, `partOf`, `source` and
  `asOf` that ROWS state, and no `estimate` or `mtbf`,
- the words that SOURCES.md quotes in prose and for what was not shipped are on their pages,
  and the pages that must not mention a thing do not.

`--emit DIR` writes the rows and constraints of SOURCES.md sections 1 and 4 there.
Exit status 0 when everything holds; the errors are printed otherwise.
"""
import argparse, html, os, re, sys, tempfile, urllib.request

ASOF = '2026-12-04'
REPO = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')

PAGES = {
    'aws_tgw_sla': 'https://aws.amazon.com/transit-gateway/sla/',
    'aws_vpn_sla': 'https://aws.amazon.com/vpn/site-to-site-vpn-sla/',
    'aws_dx_sla': 'https://aws.amazon.com/directconnect/sla/',
    'aws_vpc_sla': 'https://aws.amazon.com/vpc/sla/',
    'aws_vpc_faq': 'https://aws.amazon.com/vpc/faqs/',
    'aws_vpc_doc': 'https://docs.aws.amazon.com/vpc/latest/userguide/what-is-amazon-vpc.html',
    'aws_subnet_doc': 'https://docs.aws.amazon.com/vpc/latest/userguide/configure-subnets.html',
    'aws_igw_doc': 'https://docs.aws.amazon.com/vpc/latest/userguide/VPC_Internet_Gateway.html',
    'aws_tgw_doc': 'https://docs.aws.amazon.com/vpc/latest/tgw/how-transit-gateways-work.html',
    'aws_vpn_doc': 'https://docs.aws.amazon.com/vpn/latest/s2svpn/VPNTunnels.html',
    'gcp_vpn_sla': 'https://cloud.google.com/network-connectivity/docs/vpn/sla',
    'gcp_ic_sla': 'https://cloud.google.com/network-connectivity/docs/interconnect/sla',
    'gcp_sla_index': 'https://cloud.google.com/network-connectivity/sla',
    'gcp_subnet_doc': 'https://cloud.google.com/vpc/docs/subnets',
    'gcp_vpn_doc': 'https://cloud.google.com/network-connectivity/docs/vpn/concepts/overview',
}

# (provider, Id, extends, sla, type, source page, sla quote [commitment, row or None], unit in the
#  page's words, constraints {name: (value, basis, [(page, quote)])})
ROWS = [
 ('aws', 'Vpc', 'Network', None, None, 'aws_vpc_faq', None, '(no SLA)',
  {'in': ('Region', 'definition', [('aws_vpc_faq', 'Can a VPC span multiple Availability Zones? Yes.'), ('aws_vpc_doc', 'Your AWS account includes a default VPC in each AWS Region.')])}),
 ('aws', 'Subnet', 'Network', None, None, 'aws_subnet_doc', None, '(no SLA)',
  {'in': ('Zone', 'quote', [('aws_subnet_doc', 'Each subnet must reside entirely within one Availability Zone and cannot span zones.')]),
   'partOf': ('Vpc', 'quote', [('aws_vpc_doc', 'A subnet is a range of IP addresses in your VPC.')])}),
 ('aws', 'InternetGateway', 'Component', None, 'igw', 'aws_igw_doc', None, '(no SLA)',
  {'type': ('igw', 'name', [('aws_igw_doc', 'An internet gateway is a horizontally scaled, redundant, and highly available VPC component')]),
   'in': ('Region', 'definition', [('aws_igw_doc', 'To use an internet gateway, you must attach it to a VPC and configure routing.'), ('aws_vpc_faq', 'Can a VPC span multiple Availability Zones? Yes.')])}),
 ('aws', 'TransitGateway', 'Component', '99.9', 'tgw', 'aws_tgw_sla',
  ['For each individual Transit Gateway deployment (“Single Transit Gateway”), AWS will use commercially reasonable efforts to make the Single Transit Gateway available with a Single TGW Uptime Percentage as shown in the table below', 'Single TGW Uptime Percentage Service Credit Percentage Less than 99.9%'],
  'each individual Transit Gateway deployment (“Single Transit Gateway”)',
  {'type': ('tgw', 'name', [('aws_tgw_sla', 'AWS Transit Gateway ("Transit Gateway")')]),
   'in': ('Region', 'quote', [('aws_tgw_doc', 'a transit gateway acts as a Regional virtual router')])}),
 ('aws', 'TransitGatewayMultiAz', 'Component', '99.99', 'tgw', 'aws_tgw_sla',
  ['When a Transit Gateway is deployed concurrently across two or more AZs (“Multi-AZ Transit Gateway”), AWS will use commercially reasonable efforts to make each Multi-AZ Transit Gateway available with a Monthly Uptime Percentage as shown in the table below', 'Monthly Uptime Percentage Service Credit Percentage Less than 99.99% but greater than or equal to 99.0% 10%'],
  'each Multi-AZ Transit Gateway (attachments in two or more AZs)',
  {'type': ('tgw', 'name', [('aws_tgw_sla', 'AWS Transit Gateway ("Transit Gateway")')]),
   'in': ('Region', 'quote', [('aws_tgw_doc', 'a transit gateway acts as a Regional virtual router')])}),
 ('aws', 'TransitGatewayNetwork', 'Network', '99.9', None, 'aws_tgw_sla',
  ['For each individual Transit Gateway deployment (“Single Transit Gateway”), AWS will use commercially reasonable efforts to make the Single Transit Gateway available with a Single TGW Uptime Percentage as shown in the table below', 'Single TGW Uptime Percentage Service Credit Percentage Less than 99.9%'],
  'each individual Transit Gateway deployment (“Single Transit Gateway”)',
  {'in': ('Region', 'quote', [('aws_tgw_doc', 'a transit gateway acts as a Regional virtual router')])}),
 ('aws', 'TransitGatewayMultiAzNetwork', 'Network', '99.99', None, 'aws_tgw_sla',
  ['When a Transit Gateway is deployed concurrently across two or more AZs (“Multi-AZ Transit Gateway”), AWS will use commercially reasonable efforts to make each Multi-AZ Transit Gateway available with a Monthly Uptime Percentage as shown in the table below', 'Monthly Uptime Percentage Service Credit Percentage Less than 99.99% but greater than or equal to 99.0% 10%'],
  'each Multi-AZ Transit Gateway (attachments in two or more AZs)',
  {'in': ('Region', 'quote', [('aws_tgw_doc', 'a transit gateway acts as a Regional virtual router')])}),
 ('aws', 'SiteToSiteVpn', 'Link', '99.95', 'vpn', 'aws_vpn_sla',
  ['AWS will use commercially reasonable efforts to make each Site-to-Site VPN connection available with a Monthly Uptime Percentage of at least 99.95%', None],
  'each Site-to-Site VPN connection (AWS VPN connection category)',
  {'type': ('vpn', 'name', [('aws_vpn_sla', 'AWS Site-to-Site VPN ("Site-to-Site VPN")')]),
   'in': ('Region', 'definition', [('aws_vpn_doc', 'Each tunnel terminates in a different Availability Zone to provide increased availability.')])}),
 ('aws', 'DirectConnect', 'Link', '95.0', 'directconnect', 'aws_dx_sla',
  ['AWS will use commercially reasonable efforts to make each Connection available with a Single Connection Uptime Percentage as shown in the table below during each monthly billing cycle (the “Single Connection SLA”)', 'Single Uptime Percentage Service Credit Percentage Less than 95.0% but greater than or equal to 92.5% 10%'],
  'each Connection (a dedicated connection; ports joined as a LAG count as one)',
  {'type': ('directconnect', 'name', [('aws_dx_sla', '“Connection” is an AWS Direct Connect dedicated connection under your AWS account.')])}),
 ('gcp', 'VpcNetwork', 'Network', None, None, 'gcp_subnet_doc', None, '(no SLA)', {}),
 ('gcp', 'Subnetwork', 'Network', None, None, 'gcp_subnet_doc', None, '(no SLA)',
  {'in': ('Region', 'quote', [('gcp_subnet_doc', 'Subnets are regional resources')]),
   'partOf': ('VpcNetwork', 'quote', [('gcp_subnet_doc', 'Each VPC network consists of one or more IP address ranges called subnets')])}),
 ('gcp', 'HaVpn', 'Link', '99.99', 'vpn', 'gcp_vpn_sla',
  ['High-availability (HA) VPN (including use of HA VPN over Cloud Interconnect service for production-level applications) >=99.99%', 'where an HA VPN gateway includes at least one VPN tunnel on each interface'],
  'an HA VPN gateway with at least one tunnel on each interface (Downtime = the gateway serves no traffic through any of its tunnels); “determined on a calendar month basis per Project”',
  {'type': ('vpn', 'name', [('gcp_vpn_sla', 'Cloud VPN Service Level Agreement (SLA)')]),
   'in': ('Region', 'quote', [('gcp_vpn_doc', 'Each Cloud VPN gateway is a regional resource.')])}),
 ('gcp', 'ClassicVpn', 'Link', '99.9', 'vpn', 'gcp_vpn_sla',
  ['Classic VPN >=99.9%', '"Downtime" means a properly-configured Classic VPN gateway or HA VPN gateway under the Covered Service is not able to serve any traffic directed through any of its component tunnels.'],
  'a Classic VPN gateway (Downtime = the gateway serves no traffic through any of its tunnels); “determined on a calendar month basis per Project”',
  {'type': ('vpn', 'name', [('gcp_vpn_sla', 'Cloud VPN Service Level Agreement (SLA)')]),
   'in': ('Region', 'quote', [('gcp_vpn_doc', 'Each Cloud VPN gateway is a regional resource.')])}),
]

# What was not shipped, with the words that show why: (what, page, quote)
DROPPED = [
 ('aws DirectConnect Multi-Site Redundant (SLA of a Deployment)', 'aws_dx_sla', 'Multi-Site Redundant Deployment is a Deployment that comprises at least four Connections deployed across a minimum of two different Direct Connect locations'),
 ('aws DirectConnect Multi-Site Non-Redundant (SLA of a Deployment)', 'aws_dx_sla', 'Multi-Site Non-Redundant Deployment is a Deployment that comprises at least two Connections deployed across a minimum of two different Direct Connect locations'),
 ('aws DirectConnect: a Deployment is a set of Connections', 'aws_dx_sla', '“Deployment” is a set of one or more Connections configured to access the same Endpoint.'),
 ('gcp Dedicated Interconnect: one connection has no SLA', 'gcp_ic_sla', 'For Dedicated Interconnect, a single Interconnect connection (LACP bundle) or multiple Interconnect connections in a single edge availability domain No SLA'),
 ('gcp Partner Interconnect: one attachment has no SLA', 'gcp_ic_sla', 'For Partner Interconnect, a single VLAN attachment or multiple VLAN attachments in a single edge availability domain No SLA'),
 ('gcp Interconnect production-level row', 'gcp_ic_sla', 'Interconnect service for production-level applications >=99.99%'),
 ('gcp HA VPN over Interconnect, non-critical row', 'gcp_vpn_sla', 'High-availability (HA) VPN when only used over Cloud Interconnect service for non-critical applications >=99.9%'),
 ('gcp Cloud Router: the Network Connectivity SLA index lists only two', 'gcp_sla_index', 'This page contains service level agreements for all Network Connectivity products that provide one: Cloud VPN SLA Cloud Interconnect SLA'),
 ('aws Transit Gateway: two commitments, none for an attachment', 'aws_tgw_sla', 'AWS makes two SLA commitments for Transit Gateway: (1) a Multi-AZ Transit Gateway SLA that governs each Transit Gateway deployed across multiple AZs; and (2) a Single Transit Gateway SLA that governs Transit Gateway deployments individually.'),
 ('aws DirectConnect: hosted connections are excluded', 'aws_dx_sla', 'the SLAs do not apply to AWS Direct Connect services accessed via an AWS Partner Network (APN) Direct Connect Partner integration using either a hosted connection or hosted virtual interfaces'),
 ('aws Site-to-Site VPN: the Classic category is excluded', 'aws_vpn_sla', 'only apply to the AWS VPN connection category of Site-to-Site VPN connections, and not to the AWS Classic VPN connection category'),
 ('gcp VPC network is global (no constraint can say so)', 'gcp_subnet_doc', 'Virtual Private Cloud (VPC) networks are global resources.'),
]
# Words quoted in SOURCES.md section 3 as the reason for a judgment: (page, quote)
PROSE = [
 ('aws_dx_sla', 'AWS does not recommend using any Deployment other than a Multi-Site Redundant Deployment or a Multi-Site Non-Redundant Deployment for production workloads'),
 ('aws_dx_sla', 'Less than 95.0% but greater than or equal to 92.5%'),
 ('aws_tgw_sla', 'when all attempts to connect to and from a Virtual Private Cloud through a Multi-AZ Transit Gateway attachment fail for a period of greater than 60 consecutive seconds, despite those Multi-AZ Transit Gateway attachments being deployed in two or more Availability Zones'),
 ('gcp_vpn_sla', 'VPN tunnels under the Google-managed VPN service with Google Cloud Router, where an HA VPN gateway includes at least one VPN tunnel on each interface'),
 ('gcp_vpn_sla', 'is not able to serve any traffic directed through any of its component tunnels'),
 ('gcp_vpn_sla', 'Monthly Uptime Percentage and Financial Credit are determined on a calendar month basis per Project'),
]
# Pages that must not mention a word: (page, lower-case word)
ABSENT = [('aws_vpc_sla', 'internet gateway'), ('aws_vpc_sla', 'subnet'), ('aws_vpc_sla', 'transit gateway')]


def normalize(raw):
    t = re.sub(r'<script.*?</script>|<style.*?</style>', '', raw, flags=re.S | re.I)
    t = html.unescape(re.sub(r'<[^>]+>', ' ', t))
    return re.sub(r'\s+', ' ', t)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--pages', default=os.path.join(tempfile.gettempdir(), 'infracle-n2-pages'))
    ap.add_argument('--emit')
    args = ap.parse_args()
    os.makedirs(args.pages, exist_ok=True)
    cache = {}

    def text(key):
        if key not in cache:
            path = os.path.join(args.pages, key + '.html')
            if not os.path.exists(path):
                req = urllib.request.Request(PAGES[key], headers={'User-Agent': 'Mozilla/5.0'})
                with urllib.request.urlopen(req, timeout=90) as r:
                    open(path, 'wb').write(r.read())
            cache[key] = normalize(open(path, encoding='utf-8', errors='ignore').read())
        return cache[key]

    infra = {m: open(os.path.join(REPO, 'presets', m + '.infra'), encoding='utf-8').read() for m in ('aws', 'gcp')}
    errs, rows_md, cons = [], [], {}
    for prov, id_, ext, sla, typ, src, slaq, unit, cons_ in ROWS:
        where = f'{prov}.{id_}'
        for f in [f for f in (slaq or []) if f]:
            if f not in text(src):
                errs.append(f'{where}: sla quote not on page {src}: {f[:80]}')
        for name, (val, kind, quotes) in cons_.items():
            for pf, f in quotes:
                if f not in text(pf):
                    errs.append(f'{where}: {name} quote not on page {pf}: {f[:80]}')
        if sla and not any(f and sla + '%' in f for f in slaq):
            errs.append(f'{where}: {sla}% is not in its quote')
        m = re.search(r'export interface %s extends (\w+) \{(.*?)\n\}' % id_, infra[prov], re.S)
        got_ext, body = (m.group(1), m.group(2)) if m else (None, '')
        if got_ext != ext:
            errs.append(f'{where}: extends {got_ext} != {ext}')
        for name, want, pat in (('sla', sla, r'^\s*sla = ([\d.]+)'), ('type', typ, r'^\s*type: "([^"]+)"'),
                                ('in', cons_.get('in', (None,))[0], r'^\s*in: (\w+)'),
                                ('partOf', cons_.get('partOf', (None,))[0], r'^\s*partOf: (\w+)'),
                                ('asOf', ASOF, r'^\s*asOf = "([^"]+)"'), ('source', PAGES[src], r'^\s*source = "([^"]+)"')):
            g = re.search(pat, body, re.M)
            if (g.group(1) if g else None) != want:
                errs.append(f'{where}: file {name} {g and g.group(1)} != {want}')
        if typ and 'type' not in cons_:
            errs.append(f'{where}: type has no quote')
        if re.search(r'estimate|mtbf|mttr', body):
            errs.append(f'{where}: estimate, mtbf or mttr in a preset')
        lab = re.search(r'^\s*label = "([^"]+)"', body, re.M)
        of = {'Component': 'component', 'Link': 'link', 'Network': 'network'}[ext]
        q = '—' if not slaq else '“' + slaq[0] + '”' + (' … “' + slaq[1] + '”' if slaq[1] else '')
        rows_md.append(f'| {where} | {of} | {lab.group(1) if lab else "?"} | {sla or "—"} | {typ or "—"} | {PAGES[src]} | {q} | {unit} |')
        for name, (val, kind, quotes) in cons_.items():
            cons.setdefault((name, val, kind, tuple((PAGES[p], f) for p, f in quotes)), []).append(where)
    for what, pf, f in DROPPED:
        if f not in text(pf):
            errs.append(f'not shipped, {what}: not on page {pf}: {f[:80]}')
    for pf, f in PROSE:
        if f not in text(pf):
            errs.append(f'quoted in SOURCES.md: not on page {pf}: {f[:80]}')
    for pf, w in ABSENT:
        if w in text(pf).lower():
            errs.append(f'{pf} mentions {w!r}')
    if errs:
        print('\n'.join(errs))
        sys.exit(1)
    if args.emit:
        os.makedirs(args.emit, exist_ok=True)
        w = lambda n, s: open(os.path.join(args.emit, n), 'w', encoding='utf-8').write(s + '\n')
        w('rows.md', '\n'.join(rows_md))
        w('cons.md', '\n'.join(f'| `{n}: {v}` | {", ".join(who)} | {k}: ' + '; '.join(f'“{q}” ({u})' for u, q in qs) + ' |' for (n, v, k, qs), who in cons.items()))
        w('dropped.md', '\n'.join(f'- {w_}: “{f}” ({PAGES[pf]})' for w_, pf, f in DROPPED))
    print(f'ok: {len(ROWS)} presets, {len(cons)} constraint groups, {len(DROPPED)} not-shipped quotes, {len(PROSE)} prose quotes')


main()
