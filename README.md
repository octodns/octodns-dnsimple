## DNSimple provider for octoDNS

An [octoDNS](https://github.com/octodns/octodns/) provider that targets [DnsimpleProvider](https://developer.dnsimple.com/v2/).

### Installation

#### Command line

```
pip install octodns-dnsimple
```

#### requirements.txt/setup.py

Pinning specific versions or SHAs is recommended to avoid unplanned upgrades.

##### Versions

```
# Start with the latest versions and don't just copy what's here
octodns==0.9.14
octodns-dnsimple==0.0.1
```

##### SHAs

```
# Start with the latest/specific versions and don't just copy what's here
-e git+https://git@github.com/octodns/octodns.git@9da19749e28f68407a1c246dfdf65663cdc1c422#egg=octodns
-e git+https://git@github.com/octodns/octodns-dnsimple.git@ec9661f8b335241ae4746eea467a8509205e6a30#egg=octodns_dnsimple
```

### Configuration

```yaml
providers:
  dnsimple:
    class: octodns_dnsimple.DnsimpleProvider
    # API v2 account access token (required)
    token: letmein
    # Your account number (required)
    account: 42
    # Use sandbox (optional)
    sandbox: false
```

### Support Information

#### Records

All octoDNS record types are supported, there are some restrictions on CAA tags.

#### Dynamic

DnsimpleProvider does not support dynamic records.

#### DNSSEC

DnsimpleProvider can turn [DNSSEC](https://support.dnsimple.com/articles/dnssec/) signing on and off with the zone-level `dnssec` setting in octoDNS versions that support it. Multi-signer DNSSEC isn't supported.

```yaml
zones:
  example.com.:
    sources:
      - config
    targets:
      - dnsimple
    dnssec:
      enabled: true
```

- **Enabling** starts signing. For domains registered with DNSimple, DNSimple adds the DS record at the registry once the signed zone is served. For domains registered elsewhere, DNSimple emails you the DS record. The API doesn't return it, so octoDNS can't log it for you.
- **Disabling** takes one step and stops signing. For domains registered elsewhere, remove the DS record at the registrar first. For domains registered with DNSimple, DNSimple removes the DS record itself when it stops signing. octoDNS's safety checks refuse to stop signing while a DS record is at the parent, so for these domains the step needs `--force-dnssec-disable`. Resolvers that still cache the old DS record treat the zone as bogus until its TTL expires.

`dnssec_keys(zone)` returns only the DS records DNSimple holds at the registry, grouped by key tag and algorithm. It returns no DNSKEY records and no key state. A zone that doesn't exist or isn't signed has no keys.

- For domains registered with DNSimple, the reported DS records are the ones at the registry, which DNSimple manages for its own keys. You don't need to publish them by hand. During a key rotation, both the old and the new DS records may be reported. The registry's list also includes any DS record added by hand, for example for another signer, and the API doesn't tell those apart from DNSimple's own.
- For domains registered elsewhere, octoDNS can't report the DS record. Get it from DNSimple directly, which emails it to you after enabling, and publish it at your registrar. According to [DNSimple's support article](https://support.dnsimple.com/articles/enabling-dnssec/), DNSimple disables DNSSEC if the DS record isn't at the registrar within 7 days, and a later sync then plans enabling again, so after a re-enable publish the DS record from DNSimple's newest email.

### Development

See the [/script/](/script/) directory for some tools to help with the development process. They generally follow the [Script to rule them all](https://github.com/github/scripts-to-rule-them-all) pattern. Most useful is `./script/bootstrap` which will create a venv and install both the runtime and development related requirements. It will also hook up a pre-commit hook that covers most of what's run by CI.
