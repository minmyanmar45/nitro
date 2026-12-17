"""Inspectable lab-to-rule references; not a claim of complete vulnerability coverage."""
from dataclasses import asdict
from pathlib import Path
from ..dvwa import DVWA_MODULES
from ..juice import JUICE_MODULES
from ..bwapp import BWAPP_MODULES
from ..webgoat import WEBGOAT_MODULES, REFERENCES as WEBGOAT_REFERENCES
from ..rules import RULES
from ..sensors import taxonomy
OBSERVE_FAMILIES={'csrf','mass_assignment','func_level','idor','captcha','captcha_bypass','weak_session','open_redirect','business_logic','parameter_pollution','prompt_injection'}
OBSERVE_CODES={r.id.removesuffix('-001') for r in RULES if r.family in OBSERVE_FAMILIES}

def observation_only(code):return code.startswith('NET-OBSERVE-') or code.removesuffix('-001') in OBSERVE_CODES

def catalog():
    def modules(rows):return [asdict(m) for m in rows]
    base=Path(__file__).resolve().parents[2]/'config/sensors'
    network_path=base/'nitro.rules'; ips_path=base/'nitro-ips.rules'
    from .. import nitrocrs
    return {'nitro_crs':nitrocrs.coverage(),'network_rules':network_path.read_text() if network_path.exists() else '',
            'ips_rules':ips_path.read_text() if ips_path.exists() else '',
            'labs':{'DVWA':modules(DVWA_MODULES),'OWASP Juice Shop':modules(JUICE_MODULES),'bWAPP':modules(BWAPP_MODULES),'OWASP WebGoat':modules(WEBGOAT_MODULES)},
            'rules':[{'id':r.id,'live_code':r.id.removesuffix('-001'),'title':r.title,'family':r.family,'severity':r.severity,'sources':r.sources,'patterns':r.patterns,
                      'owasp':r.owasp,'api_owasp':r.api_owasp,'mitre':taxonomy.mitre_pair(r.id)[0],'labs':taxonomy.labs_for(r.id),
                      'automatic':not observation_only(r.id),'mitigation':r.mitigation} for r in RULES],
            'references':['https://github.com/digininja/DVWA','https://owasp.org/www-project-juice-shop/','https://www.itsecgames.com/bugs.htm',*WEBGOAT_REFERENCES],
            'webgoat_network_ids':[9901110,9901111,9901112],
            'community_rules_sources':['https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz','https://github.com/coreruleset/coreruleset'],
            'network_signatures':taxonomy.NETWORK_SIDS,
            'observation_only_sids':sorted(taxonomy.OBSERVATION_SIDS),
            'note':'WebGoat coverage includes explicit limits; high-specificity repeated evidence can trigger the existing guarded risk policy. Parameter pollution, prompt injection, CSRF and authorization context alone never authorize automatic blocking. Signatures detect visible indicators, not all vulnerabilities or successful exploitation. CSRF, IDOR, authentication and business logic require application context. TLS bodies and DOM fragments are not visible in access logs.'}
