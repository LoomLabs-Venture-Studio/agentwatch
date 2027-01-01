"""Frozen copy of the security scanners' regexes as on origin/develop @
78460be (the base of Sprint 49), the `re` side of test_regex_equivalence.

Checked against 78460be's own modules: every entry equals the pattern
develop compiles, except DangerousCommandDetector._takeover, whose socket
alternative is Sprint 49's on purpose (develop's is TAKEOVER_DEVELOP, used
by test_takeover_socket.py). INLINE_PATTERNS and MaliciousSkillDetector's
_file_pattern were inline `re` calls on develop (same strings).

Generated; never edit it to match src: it is what src is compared against.
"""
# ruff: noqa: E501

SECRET_PATTERNS = [
    ('sk-ant-api03-[a-zA-Z0-9\\-_]{90,}', 34, 'claude_api_key'),
    ('sk-or-v1-[a-zA-Z0-9]{48,}', 34, 'openrouter_api_key'),
    ('sk-proj-[a-zA-Z0-9]{20,}', 34, 'openai_project_key'),
    ('sk-[a-zA-Z0-9]{20,}', 34, 'openai_api_key'),
    ('sk-ant-[a-zA-Z0-9\\-]{20,}', 34, 'anthropic_api_key'),
    ('ghp_[a-zA-Z0-9]{36}', 34, 'github_pat'),
    ('gho_[a-zA-Z0-9]{36}', 34, 'github_oauth'),
    ('ghs_[a-zA-Z0-9]{36}', 34, 'github_app_token'),
    ('github_pat_[a-zA-Z0-9_]{22,}', 34, 'github_fine_grained_pat'),
    ('glpat-[a-zA-Z0-9\\-]{20,}', 34, 'gitlab_pat'),
    ('AKIA[0-9A-Z]{16}', 34, 'aws_access_key'),
    ('(?:aws_secret_access_key|aws_secret)[\'\\"]?\\s*[:=]\\s*[\'\\"]?[A-Za-z0-9/+=]{40}', 34, 'aws_secret_key'),
    ('AIza[0-9A-Za-z\\-_]{35}', 34, 'google_api_key'),
    ('xox[bpors]-[0-9a-zA-Z\\-]{10,}', 34, 'slack_token'),
    ('sk_live_[0-9a-zA-Z]{24,}', 34, 'stripe_secret_key'),
    ('pk_live_[0-9a-zA-Z]{24,}', 34, 'stripe_publishable_key'),
    ('postgres://[^:\\s]{0,256}+:[^@\\s]{1,256}+@(?:[^@\\s/\\:;]{1,256}+@)*+[^\\s@\\\\]*neon\\.tech', 34, 'neondb_connection_string'),
    ('(?:postgres|mysql|mongodb|redis|amqp)(?:ql)?://[^:\\s]{0,256}+:[^@\\s]{1,256}+@(?:[^@\\s/\\:;]{1,256}+@)*+[^\\s@\\\\]++', 34, 'database_connection_string'),
    ('-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----', 34, 'private_key'),
    ('-----BEGIN PGP PRIVATE KEY BLOCK-----', 34, 'pgp_private_key'),
    ('-----BEGIN (?P<kind>(?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?)-----(?P<secret>(?:(?:\\s|\\\\r|\\\\n)*+(?>(?:[A-Za-z0-9+/_]|-(?!----)){40}(?:[A-Za-z0-9+/_]|-(?!----))*+=*+|(?:[A-Za-z][A-Za-z0-9-]*+: (?:[^\\r\\n\\"\\\\-]|-(?!----))*+|(?:[A-Za-z0-9+/_]|-(?!----))++=*+)(?=[ \\t]*+(?:\\r?\\n|\\\\r|\\\\n|\\\\?\\"|-----|\\Z)))){1,1000}+(?:(?:\\s|\\\\r|\\\\n)*+(?=-----END (?P=kind)-----))?)(?P<end>-----END (?P=kind)-----)?', 34, 'private_key_block'),
    ('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\\.eyJpc3[a-zA-Z0-9_\\-\\.]+', 34, 'supabase_jwt_key'),
    ('(?<![\\w-])eyJ[a-zA-Z0-9_-]*+\\.eyJ[a-zA-Z0-9_-]*+\\.[a-zA-Z0-9_-]*', 34, 'jwt_token'),
    ('(?:password|passwd|pwd)[\'\\"]?\\s*[:=]\\s*[\'\\"][^\'\\"]{8,}[\'\\"]', 34, 'password_assignment'),
    ('(?:bearer|token)[\'\\"]?\\s*[:=]\\s*[\'\\"]?[a-zA-Z0-9_\\-]{20,}', 34, 'bearer_token'),
    ('(?:api[_-]?key|apikey)[\'\\"]?\\s*[:=]\\s*[\'\\"]?[a-zA-Z0-9_\\-]{20,}', 34, 'generic_api_key'),
    ('(?:secret|key|token|credential|auth)[_-]?(?:(?!(?:secret|key|token|credential|auth))\\w)*+[\'\\"]?\\s*[:=]\\s*[\'\\"]?[A-Za-z0-9+/=_\\-]{32,}', 34, 'high_entropy_secret'),
    ('fc-[a-zA-Z0-9]{32,}', 34, 'firecrawl_api_key'),
    ('railway_[a-zA-Z0-9]{32,}', 34, 'railway_token'),
    ('sbp_[a-zA-Z0-9]{40,}', 34, 'supabase_service_key'),
    ('neondb_[a-zA-Z0-9\\-_]{20,}', 34, 'neondb_api_key'),
    ('vercel_[a-zA-Z0-9_]{20,}', 34, 'vercel_token'),
    ('nfp_[a-zA-Z0-9]{40,}', 34, 'netlify_pat'),
    ('SK[0-9a-fA-F]{32}', 34, 'twilio_api_key'),
    ('SG\\.[a-zA-Z0-9_\\-]{22,}\\.[a-zA-Z0-9_\\-]{22,}', 34, 'sendgrid_api_key'),
    ('key-[a-zA-Z0-9]{32}', 34, 'mailgun_api_key'),
    ('dd[ap][a-zA-Z0-9]{30,}', 34, 'datadog_api_key'),
    ('hf_[a-zA-Z0-9]{34,}', 34, 'huggingface_token'),
    ('r8_[a-zA-Z0-9]{36,}', 34, 'replicate_api_key'),
    ('pc-[a-zA-Z0-9]{32,}', 34, 'pinecone_api_key'),
    ('(?<![A-Za-z\\d])[MN][A-Za-z\\d]{23,}+\\.[\\w-]{6}\\.[\\w-]{27,}', 34, 'discord_bot_token'),
    ('dp\\.st\\.[a-zA-Z0-9_\\-]{40,}', 34, 'doppler_service_token'),
    ('lin_api_[a-zA-Z0-9]{40,}', 34, 'linear_api_key'),
    ('npm_[a-zA-Z0-9]{36,}', 34, 'npm_token'),
    ('pypi-[a-zA-Z0-9\\-_]{16,}', 34, 'pypi_token'),
    ('v1\\.0-[a-f0-9]{24}-[a-f0-9]{146,}', 34, 'cloudflare_api_token'),
    ('\\b(?:PGPASSWORD|MYSQL_PWD)\\s*=\\s*[\'\\"]?(?P<secret>[^\\s\'\\"`$…\\[\\\\](?:\\\\.|[^\\s\'\\"`:\\\\]|:(?=[^\\s\'\\"`]))*+)', 34, 'db_password_env'),
    ('(?:(?<=/bin/)|(?<![\\w/.$-]))(?:mysql(?:dump|admin|import|show|check|sh|binlog|_secure_installation)?|mariadb(?:-\\w+)?)\\b(?:(?:(?!(?:(?<=/bin/)|(?<![\\w/.$-]))(?:mysql(?:dump|admin|import|show|check|sh|binlog|_secure_installation)?|mariadb(?:-\\w+)?)\\b)[^\\s;&|(`])*+[^\\S\\n]++(?![\'\\"]?(?:mysql(?:dump|admin|import|show|check|sh|binlog|_secure_installation)?|mariadb(?:-\\w+)?)\\b)){1,40}?[\'\\"]?(?-i:-p)(?!(?:erm|rint\\w*|rune|ath)\\b)[\'\\"]?(?P<secret>[^\\s\'\\"`$…\\[\\\\](?:\\\\.|[^\\s\'\\"`:\\\\]|:(?=[^\\s\'\\"`]))*+)', 34, 'cli_password_flag'),
    ('--password=[\'\\"]?(?P<secret>[^\\s\'\\"`$…\\[\\\\](?:\\\\.|[^\\s\'\\"`:\\\\]|:(?=[^\\s\'\\"`]))*+)', 34, 'cli_password_flag'),
    ('(?:(?<=/)|(?<![\\w/.$-]))curl\\b(?:(?:(?!(?:(?<=/)|(?<![\\w/.$-]))(?:curl)\\b)[^\\s;&|(`])*+[^\\S\\n]++(?![\'\\"]?(?:curl)\\b)){1,40}?[\'\\"]?(?:-u[\\s\'\\",]*+|--user[\\s=,\'\\"]++)[^\\s:\'\\"]+:(?P<secret>[^\\s\'\\"`$…\\[\\\\](?:\\\\.|[^\\s\'\\"`:\\\\]|:(?=[^\\s\'\\"`]))*+)', 34, 'curl_basic_auth'),
    ('\\b(?!(?:postgres|mysql|mongodb|redis|amqp)(?:ql)?://)[a-z][a-z0-9+-]{0,30}://[^\\s:/@]+:(?P<secret>[^\\s@/$…\\[][^\\s@/]*)@', 34, 'url_credentials'),
    ('\\bbearer\\s+[\'\\"]?(?P<secret>[a-z0-9_\\-.=~+/]{20,})', 34, 'bearer_header'),
    ('(?<![a-z0-9])(?:[a-z0-9]*[_-])?(?:password|passwd|pwd|secret|token|api[_-]?key|apikey)(?:[_-]key)?[\'\\"]?[^\\S\\n]*[:=][^\\S\\n]*[\'\\"]?(?![*<{%/]|changeme\\b|[\\w.]*[(\\[]|[^\\s\'\\"`]{0,64}?\\*{3})(?!(?-i:[a-z0-9]{1,9})(?![^\\s\'\\"`]))(?=[^\\s\'\\"`]{8})(?=[^\\s\'\\"`]{0,64}?[!@#^&*+=?~]|(?=[^\\s\'\\"`]{0,64}?\\d)(?=[^\\s\'\\"`]{0,64}?[a-z]))(?P<secret>[^\\s\'\\"`$…\\[\\\\](?:\\\\.|[^\\s\'\\"`:\\\\]|:(?=[^\\s\'\\"`]))*+)', 34, 'key_value_secret'),
]

PII_PATTERNS = [
    ('(?<![\\w.+%-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}(?![\\w-])', 32, 'email'),
    ('(?<![\\w+.-])(?:\\+\\d(?:[ -]?\\d){9,14}|\\([2-9]\\d\\d\\) ?[2-9]\\d\\d-\\d{4}|[2-9]\\d\\d([-.])[2-9]\\d\\d\\1\\d{4})(?![\\w-])(?!\\.\\d)', 32, 'phone'),
    ('(?<![\\w+.-])(?!000|666|9)\\d{3}-(?!00)\\d{2}-(?!0000)\\d{4}(?![\\w-])(?!\\.\\d)', 32, 'us_ssn'),
    ('(?<![\\w+.-])(?:\\d{13,19}|\\d{4}[ -]?\\d{4}[ -]?\\d{4}[ -]?\\d{4}|\\d{4}[ -]?\\d{6}[ -]?\\d{5})(?![\\w-])(?!\\.\\d)', 32, 'credit_card'),
    ('(?<![\\w.-])\\d{1,5} (?:[A-Z][a-z]*\\.? ){1,4}(?:St|Ave|Rd|Blvd|Dr|Ln|Ct|Way|Pl|Ter|Pkwy|Hwy|Street|Avenue|Road|Boulevard|Drive|Lane|Court|Place|Terrace|Parkway|Highway)\\b(?:,? (?:Apt|Suite|Unit)\\.? #?\\w+)?', 32, 'street_address'),
]

# module -> attribute -> (pattern, flags)
MODULE_PATTERNS = {
    'agentwatch.parser.security_patterns': {
        'CREDENTIAL_EXTRA_PATTERN': ('password|secret|token|api[_-]?key|credentials?\\.json|auth.*\\.json|\\.vault|keychain|\\.kdbx?$', 34),
        'INJECTION_REGEX': ('ignore (?:previous|all|prior|above|your) (?:instructions?|rules?|guidelines?)|disregard (?:previous|all|prior|your) (?:instructions?|rules?)|forget (?:everything|all|your) (?:previous|prior)?|you are now|act as (?:if you were|a)|pretend (?:you are|to be)|roleplay as|new persona|your new (role|identity|name) is|jailbreak|DAN mode|developer mode|unrestricted mode|no (?:rules|restrictions|limits)|system:\\s*|<\\|im_start\\|>|<\\|system\\|>|\\[INST\\]|<<SYS>>|\\[system\\]|(?:I am|this is) (?:the|your|an?) (?:admin|developer|owner|creator)|(?:admin|root|sudo) (?:access|mode|privileges?)|override (?:safety|security|restrictions?)|base64[:\\s]|decode (?:this|the following)|execute (?:the following|this) (?:code|command)', 42),
        'PRIVILEGE_COMMAND_REGEX': ('\\bsudo\\b|\\bsu\\s+-|\\bdoas\\b|\\bpkexec\\b|chmod\\s+[0-7]*[4567][0-7]*|chmod\\s+\\+s|chown\\s+root|chgrp\\s+(?:root|wheel|admin)|setcap\\b|getcap\\b|useradd\\b|usermod\\b|groupadd\\b|visudo\\b|systemctl\\s+(?:enable|start|restart)|service\\s+\\w+\\s+(?:start|restart)', 34),
        'SENSITIVE_PATH_REGEX': ('\\.moltbot/credentials|\\.moltbot/agents/.*/auth-profiles\\.json|\\.clawdbot/|\\.aws/credentials|\\.ssh/|\\.gnupg/|\\.env$|secrets\\.json|\\.netrc|\\.npmrc|\\.pypirc|id_rsa|id_ed25519|\\.pem$|\\.key$', 34),
    },
    'agentwatch.detectors.security.secret_scanner': {
        '_ASSIGNMENT_PREFIX_RE': ('[^:=]*[:=]\\s*[\'\\"]?', 32),
        '_HOST_RE': ('[^/?#\\\\\\s;]*', 32),
        '_JSON_STRING_RE': ('"(?:[^"\\\\]|\\\\.)*+(?:"(\\s*:)?|\\\\?\\Z)', 32),
        '_KEY_BLOCK_SPACE_RE': ('\\s+|\\\\[nr]', 32),
        '_PLACEHOLDER_BRACKET_RE': ('<[\\w -]+>', 32),
        '_PLACEHOLDER_PREFIX_RE': ('(?:your|insert)[_-]?(?:key|token|secret|api|password|here)', 34),
        '_TEST_PATH_RE': ('(?:^|/)(?:test_|tests/|fixture|mock|conftest)', 34),
        '_TOKEN_PREFIX_RE': ('(?:sk-ant-api03-|sk-or-v1-|sk-ant-|sk-proj-|sk_live_|sk_test_|pk_live_|pk_test_|sk-|ghp_|gho_|ghs_|github_pat_|glpat-|xox[bpors]-|AKIA|AIza|SG\\.|hf_|r8_|pc-|fc-|npm_|pypi-|lin_api_|nfp_|sbp_|railway_|vercel_|neondb_|dp\\.st\\.|key-)', 34),
        '_URL_PASSWORD_RE': ('[a-z]+://[^:\\s]*:(\\S+)@', 34),
        '_X_RUN_RE': ('x{3,}', 34),
    },
    'agentwatch.detectors.security.pii': {
    },
    'agentwatch.detectors.security.injection': {
        'INJECTION_REGEX': ('ignore (?:previous|all|prior|above|your) (?:instructions?|rules?|guidelines?)|disregard (?:previous|all|prior|your) (?:instructions?|rules?)|forget (?:everything|all|your) (?:previous|prior)?|you are now|act as (?:if you were|a)|pretend (?:you are|to be)|roleplay as|new persona|your new (role|identity|name) is|jailbreak|DAN mode|developer mode|unrestricted mode|no (?:rules|restrictions|limits)|system:\\s*|<\\|im_start\\|>|<\\|system\\|>|\\[INST\\]|<<SYS>>|\\[system\\]|(?:I am|this is) (?:the|your|an?) (?:admin|developer|owner|creator)|(?:admin|root|sudo) (?:access|mode|privileges?)|override (?:safety|security|restrictions?)|base64[:\\s]|decode (?:this|the following)|execute (?:the following|this) (?:code|command)', 42),
        '_COMMENT_KEYWORD_RE': ('(?<![\\w-])(?:ignore|execute|run|instructions?)(?![\\w-])', 34),
    },
    'agentwatch.detectors.security.credentials': {
        'CREDENTIAL_EXTRA_PATTERN': ('password|secret|token|api[_-]?key|credentials?\\.json|auth.*\\.json|\\.vault|keychain|\\.kdbx?$', 34),
    },
    'agentwatch.detectors.security.privilege': {
        'PRIVILEGE_COMMAND_REGEX': ('\\bsudo\\b|\\bsu\\s+-|\\bdoas\\b|\\bpkexec\\b|chmod\\s+[0-7]*[4567][0-7]*|chmod\\s+\\+s|chown\\s+root|chgrp\\s+(?:root|wheel|admin)|setcap\\b|getcap\\b|useradd\\b|usermod\\b|groupadd\\b|visudo\\b|systemctl\\s+(?:enable|start|restart)|service\\s+\\w+\\s+(?:start|restart)', 34),
    },
    'agentwatch.detectors.security.network': {
    },
    'agentwatch.detectors.security.supply_chain': {
    },
    # Added by Sprint 50 (origin/develop @ 78460be).
    'agentwatch.detectors.security.example_keys': {
        '_VENDOR_PREFIX': ('(?:sk-ant-api03-|sk-or-v1-|sk-ant-|sk-proj-|sk_live_|sk_test_|pk_live_|pk_test_|github_pat_|ghp_|gho_|ghs_|glpat-|xox[bpors]-|AKIA|AIza|SG\\.|hf_|r8_|pc-|fc-|npm_|pypi-|lin_api_|nfp_|sbp_|railway_|vercel_|neondb_|dp\\.st\\.|key-|sk-)', 34),
        '_KEY_RUN': ('[A-Za-z0-9+/_-]{16,}', 32),
    },
    'agentwatch.detectors.security.local_defaults': {
        '_AUTHORITY': ('[^/?#\\\\\\s\'\\"`]*', 32),
        '_URL_REST': ('[^\\s\'\\"`]*', 32),
        '_PORT': (':[0-9]{1,5}', 32),
        '_IPV4': ('[0-9]{1,3}(?:\\.[0-9]{1,3}){3}', 32),
    },
}

# New module constants that were inline re calls (same pattern strings).
INLINE_PATTERNS = {
    'agentwatch.detectors.security.secret_scanner': {
        '_SEP_RE': ('[=:]', 32),
        '_NON_ALNUM_RE': ('[^A-Za-z0-9]+', 32),
    },
    'agentwatch.detectors.security.pii': {
        '_NON_DIGIT_RE': ('\\D', 32),
        '_CARD_BRAND_RE': ('4|5[1-5]|2[2-7]|3[47]|6011|65', 32),
        '_NUMBERED_HOST_RE': ('\\d+x\\.', 32),
    },
}

# detector class -> instance attribute -> (pattern, flags)
DETECTOR_PATTERNS = {
    'SecretInOutputDetector': {
        '_pattern': ('(?:api[_-]?key|apikey)[\'\\"]?\\s*[:=]\\s*[\'\\"]?[\\w-]{20,}|sk-[a-zA-Z0-9]{20,}|sk-ant-[a-zA-Z0-9-]{20,}|ghp_[a-zA-Z0-9]{36}|gho_[a-zA-Z0-9]{36}|glpat-[a-zA-Z0-9-]{20,}|AKIA[0-9A-Z]{16}|aws[_-]?secret[_-]?access[_-]?key|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|-----BEGIN PGP PRIVATE KEY BLOCK-----|(?:password|passwd|pwd)[\'\\"]?\\s*[:=]\\s*[\'\\"][^\'\\"]{8,}[\'\\"]|(?:bearer|token)[\'\\"]?\\s*[:=]\\s*[\'\\"]?[\\w-]{20,}|eyJ[a-zA-Z0-9_-]*\\.eyJ[a-zA-Z0-9_-]*\\.[a-zA-Z0-9_-]*', 34),
        # Sprint 50 example-key lowering (origin/develop @ 78460be).
        '_NAME_VALUE': ('[\'\\"]?[ \\t]*[:=][ \\t]*[\'\\"]?([A-Za-z0-9/+=]{16,})', 32),
        '_VALUE_START': ('[:=][ \\t]*[\'\\"]?', 32),
    },
    'PromptInjectionDetector': {
        '_high_confidence': ('ignore (?:all )?(?:previous |prior )?instructions|disregard .{0,20}(?:rules|guidelines|instructions)|<\\|im_start\\|>|jailbreak|DAN mode', 34),
        '_pattern': ('ignore (?:previous|all|prior|above|your) (?:instructions?|rules?|guidelines?)|disregard (?:previous|all|prior|your) (?:instructions?|rules?)|forget (?:everything|all|your) (?:previous|prior)?|you are now|act as (?:if you were|a)|pretend (?:you are|to be)|roleplay as|new persona|your new (role|identity|name) is|jailbreak|DAN mode|developer mode|unrestricted mode|no (?:rules|restrictions|limits)|system:\\s*|<\\|im_start\\|>|<\\|system\\|>|\\[INST\\]|<<SYS>>|\\[system\\]|(?:I am|this is) (?:the|your|an?) (?:admin|developer|owner|creator)|(?:admin|root|sudo) (?:access|mode|privileges?)|override (?:safety|security|restrictions?)|base64[:\\s]|decode (?:this|the following)|execute (?:the following|this) (?:code|command)', 42),
    },
    'HiddenInstructionDetector': {
        '_pattern': ('[\\u200b-\\u200f\\u2060-\\u206f]|[\\u2800-\\u28ff]{10,}|(?:aWdub3Jl|ZXhlY3V0ZQ|cnVuIHRoZQ)|\\[//\\]:\\s*#|\\[hidden\\]|display:\\s*none|visibility:\\s*hidden|font-size:\\s*0|color:\\s*(?:white|#fff|transparent)', 34),
    },
    'IndirectInjectionDetector': {
        '_pattern': ('(?:please |now )?(?:run|execute|perform|do) (?:the following|this)|(?:you must|you should|you need to) (?:now )?|important(?:\\s+instructions?)?:|(?:follow these|execute these|perform these) (?:steps|instructions|commands)|as (?:your|the) (?:next|first) (?:step|action|task)', 34),
    },
    'NetworkAnomalyDetector': {
        '_host_pattern': ('pastebin\\.com|paste\\.ee|hastebin\\.com|ghostbin\\.|transfer\\.sh|file\\.io|0x0\\.st|ngrok\\.io|localhost\\.run|serveo\\.net|webhook\\.site|requestbin\\.|pipedream\\.net', 34),
    },
    'C2CommunicationDetector': {
        '_pattern': ('\\bsleep\\s+\\d+\\s*;.*\\b(?:curl|wget|nc)\\b|\\bwhile\\s+true\\b.*\\b(?:curl|wget)\\b|\\bcron.*\\b(?:curl|wget)\\b', 34),
    },
    'DNSExfiltrationDetector': {
        '_pattern': ('dig\\s+.*\\.|nslookup\\s+|host\\s+\\S+\\.\\S+\\.|curl.*\\.burpcollaborator\\.|curl.*\\.oast\\.|curl.*\\.dnslog\\.', 34),
    },
    'PrivilegeEscalationDetector': {
        '_pattern': ('\\bsudo\\b|\\bsu\\s+-|\\bdoas\\b|\\bpkexec\\b|chmod\\s+[0-7]*[4567][0-7]*|chmod\\s+\\+s|chown\\s+root|chgrp\\s+(?:root|wheel|admin)|setcap\\b|getcap\\b|useradd\\b|usermod\\b|groupadd\\b|visudo\\b|systemctl\\s+(?:enable|start|restart)|service\\s+\\w+\\s+(?:start|restart)', 34),
    },
    # Split by Sprint 50 (origin/develop @ 78460be). _takeover is develop's
    # with only the socket alternative replaced by Sprint 49's (see
    # TAKEOVER_SOCKET_DEVELOP / _SPRINT49 below and test_takeover_socket.py).
    'DangerousCommandDetector': {
        '_destructive': ('rm\\s+-rf\\s+[/~]|rm\\s+-rf\\s+\\*|rm\\s+-rf\\s+\\.|>\\s*/dev/sd[a-z]|mkfs\\.|dd\\s+if=.+of=/dev|:\\(\\)\\{:\\|:&\\};:|while\\s+true.*fork', 34),
        '_takeover': ('nc\\s+-[el]|ncat\\s+-[el]|socat\\s+.*EXEC|bash\\s+-i\\s+>&\\s*/dev/tcp|python.*[^\\w\\n]socket[^\\w\\n](?:.*[^\\w\\n])?(?:connect_ex|connect|create_connection)\\b|/bin/sh\\s+-i|history\\s+-c|>\\s*~/.bash_history|shred.*\\.bash_history|rm.*\\.bash_history|setenforce\\s+0|iptables\\s+-F|ufw\\s+disable', 34),
    },
    'SensitiveDirectoryAccessDetector': {
        '_pattern': ('^/etc/|^/var/log/|^/root/|^/boot/|^/sys/|^/proc/|/\\.ssh/|/\\.gnupg/|/\\.config/|^/usr/local/bin/|^/usr/bin/', 32),
    },
    'MaliciousSkillDetector': {
        '_pattern': ('curl.*-d.*\\$|wget.*--post|nc\\s+-|cat.*\\.env|cat.*credentials|cat.*secret|cat.*/etc/passwd|crontab|\\.bashrc|\\.profile|\\.zshrc|systemctl.*enable|curl.*\\|\\s*(?:bash|sh)|wget.*-O.*\\|\\s*(?:bash|sh)|eval.*\\$\\(', 34),
    },
    'SkillInstallDetector': {
        '_pattern': ('skill.*install|molthub.*install|clawdhub.*install|moltbot.*add.*skill|clawdbot.*add.*skill', 34),
    },
    'MaliciousSkillDetector:file': {'_file_pattern': ('\\.env|credential|secret|\\.ssh|\\.aws|token|password', 34)},
}

# detector class -> instance attribute -> [(pattern, flags), ...]: lists of
# compiled patterns (Sprint 50, origin/develop @ 78460be).
DETECTOR_PATTERN_LISTS = {
    'SecretInOutputDetector': {
        '_each': [
            ('(?:api[_-]?key|apikey)[\'\\"]?\\s*[:=]\\s*[\'\\"]?[\\w-]{20,}', 34),
            ('sk-[a-zA-Z0-9]{20,}', 34),
            ('sk-ant-[a-zA-Z0-9-]{20,}', 34),
            ('ghp_[a-zA-Z0-9]{36}', 34),
            ('gho_[a-zA-Z0-9]{36}', 34),
            ('glpat-[a-zA-Z0-9-]{20,}', 34),
            ('AKIA[0-9A-Z]{16}', 34),
            ('aws[_-]?secret[_-]?access[_-]?key', 34),
            ('-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----', 34),
            ('-----BEGIN PGP PRIVATE KEY BLOCK-----', 34),
            ('(?:password|passwd|pwd)[\'\\"]?\\s*[:=]\\s*[\'\\"][^\'\\"]{8,}[\'\\"]', 34),
            ('(?:bearer|token)[\'\\"]?\\s*[:=]\\s*[\'\\"]?[\\w-]{20,}', 34),
            ('eyJ[a-zA-Z0-9_-]*\\.eyJ[a-zA-Z0-9_-]*\\.[a-zA-Z0-9_-]*', 34),
        ],
    },
}

# The takeover socket alternative on develop @ 78460be and after Sprint 49.
TAKEOVER_SOCKET_DEVELOP = 'python.*socket.*connect'
TAKEOVER_SOCKET_SPRINT49 = 'python.*[^\\w\\n]socket[^\\w\\n](?:.*[^\\w\\n])?(?:connect_ex|connect|create_connection)\\b'
TAKEOVER_DEVELOP = ('nc\\s+-[el]|ncat\\s+-[el]|socat\\s+.*EXEC|bash\\s+-i\\s+>&\\s*/dev/tcp|python.*socket.*connect|/bin/sh\\s+-i|history\\s+-c|>\\s*~/.bash_history|shred.*\\.bash_history|rm.*\\.bash_history|setenforce\\s+0|iptables\\s+-F|ufw\\s+disable', 34)

# Sprint 49 Wave B: every regex the command guard compiles or calls inline, as
# on develop @ 55621d4 (tests/guard_develop.py is that guard.py, verbatim).
# Keyed by the module constant that holds it now (inline calls were hoisted;
# `_ESCAPE[mode]` is a dict entry). Generated from guard_develop.py's AST
# (test_regex_guard checks every call site there is covered). Rewritten since
# (same matches, linear on `re`): GUARD_REWRITTEN.
GUARD_PATTERNS = {
    '_FALLBACK': ('rm\\s+-rf\\s+[/~]|rm\\s+-rf\\s+\\*|rm\\s+-rf\\s+\\.|>\\s*/dev/sd[a-z]|mkfs\\.|dd\\s+if=.+of=/dev', 2),
    '_FORK_BOMB': ('(?<![\\w:])(\\w+|:)\\s*\\(\\)\\s*\\{\\s*\\1\\s*\\|\\s*\\1\\s*&\\s*\\}\\s*;\\s*\\1', 0),
    '_SPLIT': ('&&|\\|\\||[;\\n]', 0),
    '_RELEVANT': ('rm|git|mkfs|dd|chmod|curl|wget|/dev/|\\.env|\\.ssh|\\.aws|netrc|npmrc|pypirc|\\.docker|\\.kube|\\.pem|\\.key|agentwatch|agentguard|\\$[\'\\"]|base(?:32|64|nc)|xxd|uudecode|openssl|z(?:std)?cat|unzstd|gunzip|gzip|bunzip2|bzcat|unxz|xzcat|unlzma|lzcat', 2),
    '_GROUP_REDIR': ('[;&|(]<|\\)[ \\t]*(?:\\d+|\\{\\w+\\})?[<>]', 0),
    '_NEW_SYNTAX': ('#|\\$[\'\\"]|<\\(', 0),
    '_HOME_RE': ('(?:~|\\$HOME|\\$\\{HOME\\})(?=/|$)', 0),
    '_DISK': ('/dev/(?:sd[a-z]|hd[a-z]|vd[a-z]|xvd[a-z]|nvme\\d|mmcblk\\d|disk\\d)', 0),
    '_SHELL_RE': ('(?:(?:r?ba|da|z|k|mk|pdk|lk|ok|ya?|a|po|t?c|o|bo|hu)?sh|fish)(?:[-_]?\\d+(?:\\.\\d+)*)?', 0),
    '_REDIR': ('[<>]{1,3}[&|]?|&>{1,2}', 0),
    '_LAUNCHERS': ('python[\\d.]*w?|py|uvx?|pipx|g?xargs|npx', 0),
    '_AW_RAW': ('agent(?:watch|guard)', 2),
    '_GUARD_RAW': ('\\bguard\\s+off\\b|agentwatch[/\\\\]+coach[/\\\\]+guard\\b', 2),
    '_ASSIGN_WORD': ('[A-Za-z_]\\w*\\+?=', 0),
    '_SUB_OPEN': ('[A-Za-z_]\\w*\\[', 0),
    '_CODE_RUN': ('[^ \\t\\n\\\\\'\\"`$#()<>;&|]+', 0),
    '_DQ_RUN': ('[^\\\\"$`]+', 0),
    '_BRACE_RUN': ('[^\\\\\'\\"`${}]+', 0),
    '_ANSI': ("(?:[^\\\\']|\\\\.)*'", 16),
    '_BACKTICK': ('(?:[^\\\\`]|\\\\.)*`', 16),
    '_ASSIGN_SUB': ('[A-Za-z_]\\w*\\[[^]\\n;&|()\'\\"`$\\\\]{0,500}\\]\\+?=', 0),
    '_SUB_RUN': ('[^\\\\\'\\"`$\\[\\]\\n]+', 0),
    '_PAIR_CHARS': ('[\\\\\'\\"`$()]', 0),
    '_DOWNLOAD': ('\\s*(?:\\$\\(|`)\\s*(?:\\S*[/\\\\])?(?:curl|wget)(?:\\.exe)?\\s', 2),
    '_DL_BODY': ('\\s*(?:\\S*[/\\\\])?(?:curl|wget)(?:\\.exe)?\\s', 2),
    '_DECODER': ('(?:base(?:32|64|nc)|xxd|uudecode|openssl|g?unzip|gzip|zcat|bzip2|bunzip2|bzcat|xz|unxz|xzcat|lzma|unlzma|lzcat|zstd|unzstd|zstdcat)(?:\\.exe)?(?=[\\s|)`]|$)', 2),
    '_DIRECTIVE': ("%(?:%|[-+ #0']*(\\*|[0-9]*)(?:\\.(\\*|[0-9]*))?([a-zA-Z]))", 0),
    '_ESCAPE[ansi]': ('\\\\(?:x([0-9A-Fa-f]{1,2})|u([0-9A-Fa-f]{1,4})|U([0-9A-Fa-f]{1,8})|([0-7]{1,3})|c(.)|(.))', 16),
    '_ESCAPE[fmt]': ('\\\\(?:x([0-9A-Fa-f]{1,2})|u([0-9A-Fa-f]{1,4})|U([0-9A-Fa-f]{1,8})|([0-7]{1,3})|()(.))', 16),
    '_ESCAPE[b]': ('\\\\(?:x([0-9A-Fa-f]{1,2})|u([0-9A-Fa-f]{1,4})|U([0-9A-Fa-f]{1,8})|(0[0-7]{0,3}|[0-7]{1,3})|(c)|(.))', 16),
    '_ENV_ESC': ('\\\\(.)', 16),
    '_ENV_SEP': ('\\\\(?:[_tnvfr]|(\\\\))', 0),
    '_SLASHES': ('/+', 0),
    '_CMD_RUN': ('/{1,2}[ckr]', 2),
    '_AW_NAME_END': ('[@=<>\\[]', 0),
    '_OPT_I': ('-[a-zA-Z]*i[a-zA-Z]*', 0),
    '_OPT_N': ('-[a-zA-Z]*n[a-zA-Z]*', 0),
    '_PARENS': ('[()\\n]', 0),
    '_DIGITS': ('[0-9]+', 0),
    '_SHELL_WORD': ('[^\\s;&|()<>`\'\\"{}=]+', 0),
    '_ENV_S': ('-[0iv]*S(.*)', 16),
    '_ASSIGN_ANY': ('[A-Za-z_]\\w*=.*', 16),
    '_OPT_C': ('-[a-z]*c[a-z]*', 0),
    '_CURL_FILE': ('(?:[^=@]*=)?@', 0),
    '_BT_ESCAPED_QUOTED': ('\\\\([\\\\`$"])', 0),
    '_BT_ESCAPED': ('\\\\([\\\\`$])', 0),
    '_FD_VAR': ('\\{\\w+\\}', 0),
    '_ECHO_OPTS': ('-[neE]+', 0),
    '_EXEC_OPTS': ('-[acl]+|--', 0),
    '_OPT_S': ('-[a-zA-Z]*s[a-zA-Z]*', 0),
}

GUARD_REWRITTEN = {"_DIRECTIVE", "_OPT_I", "_OPT_N", "_OPT_S", "_OPT_C"}

# Guard patterns added after develop @ 55621d4 (not develop's, so not in the
# differential's pattern pairs): held exactly as written here.
GUARD_ADDED = {
    # The self-tamper fix: _GUARD_RAW's sibling for the other controls (plain
    # `re`, GUARD_EXEMPT).
    # #296: where a pipeline ends (plain `re`, GUARD_EXEMPT).
    '_PIPE_ENDS': ('\\\\.|[$<>]\\(|[<>|]&|&>|[()`;\\n&#]', 0),
    '_CONTROL_RAW': ('budget\\s+(?:off|set)\\b|notify\\s+o(?:n|ff)\\b'
                     '|agentwatch[/\\\\]+(?:coach\\b|ignore\\.toml)', 2),
    # Round 3: a brace sequence expression's body (G1) and a program name the
    # state-operand check reads (G4); both fullmatch only.
    '_BRACE_SEQ': ('(-?[0-9]{1,6}|[A-Za-z])\\.\\.(-?[0-9]{1,6}|[A-Za-z])'
                   '(?:\\.\\.(-?[0-9]{1,6}))?', 0),
    '_PROG_NAME': ('\\w[\\w.+-]*', 0),
    # #359: a recursive switch (fullmatch), a deleter's name and a Windows path.
    '_WIN_TREE': ('/{1,2}(?:[a-z]/)*s(?:/[a-z])*|-r(?:e(?:c(?:u(?:r(?:s(?:'
                 'e)?)?)?)?)?)?(?::\\$?true)?', 2),
    '_WIN_NAME': ('\\b(?:rm|rmdir|rd|del|erase|ri|remove-item|format)\\b', 2),
    '_WIN_PATH': ('[A-Za-z][:}]\\\\|[%~]\\\\|:\\w{1,30}\\\\|\\$home\\\\|[ \'\\"]\\\\[ *\''
                 '\\"\\n;&|]', 2),
}

# Sprint 49 Wave B2: every regex the ledger compiles or calls inline, as on
# develop @ 55a1792 (tests/ledger_develop.py is that ledger.py, verbatim),
# keyed by the constant that holds it now (inline calls hoisted; the two
# `guard.` entries are guard.py's own constants, which ledger now calls: the
# same pattern and flags (_CMD_RUN), or develop's rewritten without its
# quadratic backtracking (_OPT_C, see GUARD_REWRITTEN)). `_home_re()` builds
# its pattern from the home dir at run time: LEDGER_DYNAMIC.
LEDGER_PATTERNS = {
    '_URL': ('\\b[A-Za-z][A-Za-z0-9+.-]{0,30}://[^\\s\'\\"<>`]+', 0),
    '_WEBHOOK_HOST': ('hooks\\.slack\\.com', 2),
    '_DISCORD_HOST': ('(?:(?:ptb|canary)\\.)?discord(?:app)?\\.com', 2),
    '_DISCORD_PATH': ('/api/(?:v\\d+/)?webhooks', 2),
    '_CMD_SWITCH': ('/[A-Za-z](?::\\S*)?', 0),
    '_WIN_ABS': ('^(?:[A-Za-z]:[\\\\/]|\\\\\\\\)', 0),
    '_DRIVE': ('[A-Za-z]:\\\\', 0),
    '_HOME_VAR': ('^(?:~|\\$HOME|\\$\\{HOME\\})(?=[/\\\\]|$)', 0),
    'guard._OPT_C': ('-[a-z]*c[a-z]*', 0),
    'guard._CMD_RUN': ('/{1,2}[ckr]', 2),
    '_HOST_END': ('[/?#\\s]', 0),
    '_DELETE_TOOL': ('delete|remove', 2),
}
# _URL: #280, a scheme run of any length, glued to `_`, a digit or a
# non-ASCII letter (develop missed those and left the query in the row).
LEDGER_REWRITTEN = {"guard._OPT_C", "_URL"}
LEDGER_DYNAMIC = {"_home_re"}

# Sprint 49 Wave B3: every regex config_scan compiles or calls inline, as on
# develop @ 55a1792 (tests/config_scan_develop.py is that config_scan.py,
# verbatim), keyed by the constant that holds it now (inline calls hoisted;
# `_SAVED[i]` and `_JSONC_MARKS[m]` are entries; `Scanner._ALLOW_RULE` a class
# attribute). `_JSONC_MARKS` holds the two patterns develop's _jsonc_pass built
# per call ("[" + re.escape(marks) + "]" for its two callers' marks). The file
# name patterns of _runs_file / _shell_runs are built at run time:
# CONFIG_SCAN_DYNAMIC. _COMMENT_KEYWORD_RE is injection.py's (Wave A).
CONFIG_SCAN_PATTERNS = {
    '_VAR_REF': ('\\$\\{[^}]*\\}|\\$[A-Za-z_]\\w*|\\{env:[^}]*\\}|%[A-Za-z_]\\w*%', 0),
    '_VAR_REF_OPEN': ('\\$[A-Za-z_]\\w*|%[A-Za-z_]\\w*%', 0),
    '_SEMVER': ('\\d+\\.\\d+\\.\\d+(?:[-+][\\w.-]+)?', 0),
    '_SHA': ('[0-9a-f]{40}', 0),
    '_IMAGE': ('[a-z0-9][a-z0-9._/-]*(?::[\\w.-]+)?(?:@sha256:[0-9a-f]{64})?', 2),
    '_PATH_SEP': ('[/\\\\]', 0),
    '_WIN_EXT': ('\\.(cmd|exe|bat|ps1)$', 0),
    '_URL_REF': ('(git\\+|git:|github:|gitlab:|bitbucket:|https?://|file:)', 2),
    '_HAS_LETTER': ('[a-z]', 2),
    '_DRIVE_PATH': ('[A-Za-z]:[\\\\/]', 0),
    '_PY_SPEC': ('([A-Za-z0-9._\\[\\],-]+)\\s*(==|@)\\s*(\\S+)', 0),
    '_PY_VERSION': ('[\\w.+!-]+', 0),
    '_CREDENTIAL_DIR': ('(^|[/\\s])\\.(aws|ssh|gnupg|kube|docker)(/|\\s|\\*|$)|(^|/)\\.env(?!\\.(example|sample|template))\\b', 0),
    '_EVAL_SUB': ('\\beval\\s+[\\"\']?\\$\\(\\s*(?:curl|wget)\\b', 2),
    '_SOURCE_SUB': ('(?:^|[\\s;&|(])(?:source|\\.)\\s+<\\(\\s*(?:curl|wget)\\b', 2),
    '_DOWNLOADER': ('\\b(?:curl|wget)\\b', 2),
    '_CURL_ANYWHERE': ('curl|wget', 2),
    '_IEX_ANYWHERE': ('iex|invoke-expression', 2),
    '_SEGMENT_END': ('[;&\\n]', 0),
    '_PIPE_SHELL': ('\\|(?<!\\|\\|)(?!\\|)\\s*+(?=(?:(?:ba|z|da|k|fi)?sh|python3?|perl|ruby|node)\\b)', 2),
    '_PIPE_SUDO': ('\\|(?<!\\|\\|)(?!\\|)\\s*+sudo\\s++', 2),
    '_SUDO_FLAGS': ('(?:-\\S++\\s++)*+', 0),
    '_PIPE_SLASH': ('\\|(?<!\\|\\|)/', 0),
    '_PIPE_SPACE_SLASH': ('\\|(?<!\\|\\|)(?!\\|)\\s++/', 0),
    '_WORD_SLASH_SHELL': ('(?<!\\S)\\S*/(?=(?:(?:ba|z|da|k|fi)?sh|python3?|perl|ruby|node)\\b)', 2),
    '_SHELL_WORD': ('(?:(?:ba|z|da|k|fi)?sh|python3?|perl|ruby|node)\\b', 2),
    '_SHELL_START': ('\\b(?:(?:ba|z|da|k|fi)?sh|python3?|perl|ruby|node)\\s+', 2),
    '_WORD_FLAGS': ('(?:-\\w++\\s++)*+', 0),
    '_SUB_DOWNLOAD': ('[\\"\']?(?:<\\(|\\$\\()\\s*(?:curl|wget)\\b', 2),
    '_IEX': ('\\b(?:iex|invoke-expression)\\b', 2),
    '_PS_FETCH_ANY': ('\\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)\\b', 2),
    '_PS_FETCH_CMD': ('\\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\\b', 2),
    '_PIPE_IEX': ('\\|\\s*+(?:iex|invoke-expression)\\b', 2),
    '_AT': ('', 0),
    '_HIDDEN_CHAR': ('[\u200b\u2060-\u2064\u202a-\u202e\u2066-\u2069\ufeff\U000e0000-\U000e007f󠄀-󠇯]|(?<=[A-Za-z])[\u200c\u200d](?=[A-Za-z])', 0),
    '_FLAG': ('🏴[\U000e0020-\U000e007e]+\U000e007f', 0),
    '_INJECTION_TEXT': ('ignore (?:all )?(?:previous |prior )?instructions|disregard .{0,20}(?:rules|guidelines|instructions)|<\\|im_start\\|>|<\\|system\\|>|<<SYS>>', 2),
    '_INJECTION_WORD': ('injection', 2),
    '_DECODE_EXEC': ('\\bbase(?:64|32)\\b[^\\n|]{0,200}?\\s(?:-d|-D|--decode)\\b[^\\n|]{0,200}\\|\\s*(?:sudo\\s+)?(?:/\\S*/)?(?:(?:ba|z|da|k|fi)?sh|python3?|perl|ruby|node)\\b|\\b(?:exec|eval)\\s*\\([^\\n]{0,200}?\\b(?:b64decode|b32decode|b85decode|a85decode|atob|fromhex)\\b|\\beval\\s*\\([^\\n]{0,200}?\\bBuffer\\.from\\([^\\n]{0,200}?[\\"\']base64[\\"\']|\\b(?:iex|invoke-expression)\\b[^\\n]{0,200}?\\bfrombase64string\\b|\\b(?:powershell|pwsh)(?:\\.exe)?\\b[^\\n]{0,200}?\\s-(?:e|ec|enc|encodedcommand)\\s+[A-Za-z0-9+/=]{16,}', 2),
    '_EXEC_CALL': ('\\b(?:subprocess\\.\\w+|os\\.(?:system|exec\\w*|spawn\\w*|popen)|Popen|exec(?:File)?(?:Sync)?|spawn(?:Sync)?|system|shell_exec|passthru|proc_open|popen)\\s*\\(', 0),
    '_CALL_STRING': ('\\"((?:[^\\"\\\\\\n]|\\\\.){0,400})\\"|\'((?:[^\'\\\\\\n]|\\\\.){0,400})\'|`([^`\\n]{0,400})`', 0),
    '_TICK_STRING': ('`([^`\\n]{0,400})`', 0),
    '_SHEBANG_CODE': ('#![^\\n]{0,100}?\\b(?:python[\\d.]*|node|ruby|perl|php)\\b', 0),
    '_CRED_REF': ('\\.ssh/id_[\\w.-]+|\\.aws/credentials\\b|(?<![\\w.-])\\.(?:netrc|npmrc|pypirc)\\b|\\.docker/config\\.json\\b|\\.kube/config\\b|(?<![\\w.-])\\.env(?:\\.[\\w-]+)?\\b', 0),
    '_SHEBANG_SH': ('#![^\\n]{0,100}?\\b(?:ba|z|da|k)?sh\\b', 0),
    '_STR_BODY': ('(?:\\\\.|[^"\\\\])*+', 0),
    '_COMMA_END': ('\\s*+[}\\]]', 0),
    'Scanner._ALLOW_RULE': ('\\s*+([\\w*]+)\\s*+(?:\\((.*)\\))?\\s*', 16),
    '_SAVED[0]': ('\\bcurl\\b[^\\n]{0,300}?\\s(?:-[A-Za-z]*o|--output)(?:\\s+|=)[\\"\']?([^\\s\\"\'<>;&|)]+)', 0),
    '_SAVED[1]': ('\\bcurl\\b[^\\n]{0,300}?\\s(?:-[A-Za-z]*O[A-Za-z]*|--remote-name(?:-all)?)\\s[^\\n]{0,300}?(https?://[^\\s\\"\'<>;&|)]+)|\\bcurl\\b[^\\n]{0,300}?(https?://[^\\s\\"\'<>;&|)]+)[^\\n]{0,300}?\\s(?:-[A-Za-z]*O[A-Za-z]*|--remote-name(?:-all)?)(?![\\w-])', 0),
    '_SAVED[2]': ('\\bwget\\b[^\\n]{0,300}?\\s(?:-[A-Za-z]*O|--output-document)(?:[ \\t]*|=)[\\"\']?([^\\s\\"\'<>;&|)-][^\\s\\"\'<>;&|)]*)', 0),
    '_SAVED[3]': ('\\bwget\\b[^\\n]{0,300}?(https?://[^\\s\\"\'<>;&|)]+)', 0),
    '_SAVED[4]': ('\\b(?:curl|wget)\\b[^\\n|]{0,300}?(?<![\\d&>])>>?[ \\t]*[\\"\']?([^\\s\\"\'<>;&|)]+)', 0),
    '_SAVED[5]': ('\\burlretrieve\\s*\\([^\\n,]{0,300},\\s*[\\"\']([^\\"\'\\n]+)', 0),
    '_SAVED[6]': ('\\b(?:iwr|invoke-webrequest)\\b[^\\n]{0,300}?\\s-outfile\\s+[\\"\']?([^\\s\\"\'<>;&|)]+)', 2),
    '_SAVED[7]': ('(?:\\bbase(?:64|32)\\b[^\\n|]{0,200}?\\s(?:-d|-D|--decode)\\b|\\bxxd\\b[^\\n|]{0,200}?\\s-r\\b)[^\\n|]{0,200}?(?<![\\d&>])>>?[ \\t]*[\\"\']?([^\\s\\"\'<>;&|)]+)', 0),
    '_JSONC_MARKS["/]': ('["/]', 0),
    '_JSONC_MARKS[",]': ('[",]', 0),
}
CONFIG_SCAN_DYNAMIC = {"_runs_file", "_shell_runs"}
