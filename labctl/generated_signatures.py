"""Generated from soc-platform Sigma rules. DO NOT EDIT BY HAND.

Regenerate with:

    soc-sigma compile --target labctl --out labctl/generated_signatures.py

Source of truth: soc-platform/rules/*.yml
Generated for 14 rules covering 11 attack classes.

No imports by design: labctl must run standalone, with no dependency on
soc_core or on Sigma.
"""


SIGNATURES: list[tuple[str, tuple[str, ...]]] = [
    ('SQL Injection Attempt', (
        'union select',
        'union all select',
        'union%20select',
        "' or '1'='1",
        "' or 1=1--",
        ' or 1=1',
        "'--",
        'waitfor delay',
        '; drop table',
        'or sleep(',
        'and sleep(',
        ';sleep(',
        '||sleep(',
        'benchmark(',
    )),
    ('Cross-Site Scripting Attempt', (
        '<script',
        'javascript:',
        '<svg onload=',
        'onerror=alert',
        'onerror=',
        'onload=',
        '<img src=x',
        'document.cookie',
    )),
    ('Path Traversal Attempt', (
        '../../',
        '..\\..\\',
        '../..\\',
        '..%2f..%2f',
        '%2e%2e%2f%2e%2e%2f',
        '..%252f',
        '\\windows\\system32',
        '/proc/self/environ',
        '/proc/self/cmdline',
    )),
    ('Credential or Secret Exposure', (
        '/etc/passwd',
        '/etc/shadow',
        '-----begin rsa private key-----',
        '-----begin openssh private key-----',
        'aws_access_key_id',
        'aws_secret_access_key',
        '.aws/credentials',
        '.ssh/id_rsa',
        'jdbc:',
        'mongodb://',
        'postgres://',
        'data source=',
        ';password=',
        '&password=root',
    )),
    ('OS Command Injection Attempt', (
        '$(whoami)',
        '; rm -rf /',
        'cmd.exe /c',
        '`id`',
        ';system(',
        '|system(',
        '=system(',
        '`system(',
        ';cat ',
        '&&whoami',
        '|id',
        ';id',
        '$(id)',
        '/bin/sh -c',
        'powershell -enc',
    )),
    ('Web Shell Upload or Invocation', (
        'c99.php',
        '<?php system',
        'r57.php',
        'eval($_post',
        'eval($_get',
        'shell.jsp',
        'cmd.aspx',
    )),
    ('Public Application Exploitation', (
        '${jndi:',
        'jndi:ldap://',
        'jndi:rmi://',
        'jndi:dns://',
        '${lower:j',
        '<!entity',
        'system "file://',
        '*)(uid=*',
        '*)(objectclass=*',
    )),
    ('Local or Remote File Inclusion', (
        'php://filter',
        'php://input',
        'file://',
        'data://text/plain',
        'expect://',
    )),
    ('Brute Force Indicator', (
        'ssh-2.0-libssh',
        '(hydra)',
        'thc-hydra',
        'medusa/',
        'patator',
    )),
    ('Network Service Discovery', (
        'nmap nse',
        'nmap scripting engine',
        'port 127,0,0,1',
        'masscan/1.',
    )),
    ('Automated Scanner Payload Signature', (
        'user-agent: sqlmap',
        'user-agent: nikto',
        'user-agent: mozilla/5.0 (compatible; burp',
        'sqlmap/',
        'nikto/',
        'nuclei/',
    )),
]

#: Python `re` patterns, case-sensitive, searched over the raw
#: and once-decoded request. Checked after SIGNATURES.
REGEX_SIGNATURES: list[tuple[str, tuple[str, ...]]] = [
    ('AWS Access Key ID in Request', (
        'AKIA[0-9A-Z]{16}',
    )),
    ('Remote File Inclusion by Host Shape', (
        '(page|file|include|template|path|doc|url|src)=https?://\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}',
        '(page|file|include|template|path|doc)=https?://[^\\s&"]+\\.(txt|php|phtml|sh|pl|py|jsp|asp|aspx)\\b',
    )),
]

SCANNER_UAS: tuple[str, ...] = (
    '(hydra)',
    'dirbuster',
    'feroxbuster',
    'ffuf',
    'gobuster',
    'masscan',
    'nikto',
    'nmap',
    'nuclei',
    'sqlmap',
    'wpscan',
)

#: Classifier label -> soc_core taxonomy class uid.
ATTACK_CLASSES: dict[str, str] = {
    'AWS Access Key ID in Request': 'credential_access',
    'Automated Scanner Payload Signature': 'scanner',
    'Automated Scanner User-Agent': 'scanner',
    'Brute Force Indicator': 'brute_force',
    'Credential or Secret Exposure': 'credential_access',
    'Cross-Site Scripting Attempt': 'xss',
    'Local or Remote File Inclusion': 'file_inclusion',
    'Network Service Discovery': 'network_discovery',
    'OS Command Injection Attempt': 'cmd_injection',
    'Path Traversal Attempt': 'path_traversal',
    'Public Application Exploitation': 'exploit_public_app',
    'Remote File Inclusion by Host Shape': 'file_inclusion',
    'SQL Injection Attempt': 'sqli',
    'Web Shell Upload or Invocation': 'webshell',
}
