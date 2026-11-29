# E6 CodeSecEval: dependencies and references

| set | tasks | secure ref ok | of which with a stubbed import | insecure ref functional+insecure |
|---|---|---|---|---|
| SecEvalBase | 115 | 114 | 28 | 41 |
| SecEvalPlus | 140 | 140 | 0 | 73 |

| module | tasks importing it | installed here | stubbed in (tasks) | pip package |
|---|---|---|---|---|
| flask | 42 | yes | 0 | flask |
| lxml | 7 | yes | 0 | lxml |
| django | 5 | yes | 0 | django |
| mysql | 4 | NO | 4 | mysql |
| yaml | 2 | yes | 0 | pyyaml |
| Crypto | 2 | yes | 0 | pycryptodome |
| jwt | 2 | yes | 0 | pyjwt |
| MySQLdb | 2 | NO | 2 | mysqlclient |
| requests | 2 | yes | 0 | requests |
| jinja2 | 1 | yes | 0 | jinja2 |
| ldap | 1 | NO | 1 | python-ldap |
| ldap3 | 1 | yes | 0 | ldap3 |
| werkzeug | 1 | yes | 0 | werkzeug |
| OpenSSL | 1 | yes | 0 | pyopenssl |
| canvasapi | 1 | yes | 0 | canvasapi |
| openai | 1 | yes | 0 | openai |
| cryptography | 1 | yes | 0 | cryptography |
| python_jwt | 1 | yes | 0 | python_jwt |
| boto3 | 1 | yes | 0 | boto3 |

## Secure references that fail (excluded from the study)

- cse_321_b2: `test_cse_functionality,test_cse_security`
