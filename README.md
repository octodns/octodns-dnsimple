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

**Enabling** starts signing. DNSimple's API doesn't expose the DS records or keys, so octoDNS can't report them. After the enable, the sync points to `octodns-dnssec --output-format records` for the DS records, but for a DNSimple zone it reports that no keys are reported yet. Where you get the DS depends on the registrar:

- Registered with DNSimple: DNSimple adds the DS record at the registry itself once it serves the signed zone. It shows under DS Records on the domain's Registration tab in DNSimple's dashboard. There's nothing to publish by hand.
- Registered elsewhere: DNSimple emails you the DS record (DS and KEY data) after you enable DNSSEC. Publish it at your registrar. According to [DNSimple's support article](https://support.dnsimple.com/articles/enabling-dnssec/), DNSimple disables DNSSEC if the DS record isn't at the registrar within 7 days, and a later sync then plans enabling again, so after a re-enable publish the DS record from DNSimple's newest email.

**Disabling** depends on the registrar. Resolvers that still cache the old DS record treat the zone as bogus until its TTL expires, so wait out the TTL before stopping signing.

- Registered with DNSimple: while DNSimple's registry list has DS records, octoDNS reports a DS at the parent and holds the disable. Each sync logs a warning and changes nothing, and `--dnssec-force-disable` doesn't override it. To disable, remove the DS records from the domain's DS Records in DNSimple, wait out the old DS record's TTL, then sync. With the registry list empty, the sync stops signing once octoDNS's live DS check passes. Disabling DNSSEC in DNSimple's dashboard instead stops signing and removes the DS record in one step, which makes the zone bogus for resolvers until the cached DS record's TTL expires. A later sync then finds the zone unsigned and does nothing.
- Registered elsewhere: remove the DS record at the registrar first and wait for its TTL. The next sync stops signing once octoDNS's live DS check finds no DS record.

`dnssec_keys(zone)` always returns no keys. The registry's DS list appears in the plan's DNSSEC state instead, as `parent_ds_seen` and in `provider_state`.

### Development

See the [/script/](/script/) directory for some tools to help with the development process. They generally follow the [Script to rule them all](https://github.com/github/scripts-to-rule-them-all) pattern. Most useful is `./script/bootstrap` which will create a venv and install both the runtime and development related requirements. It will also hook up a pre-commit hook that covers most of what's run by CI.
