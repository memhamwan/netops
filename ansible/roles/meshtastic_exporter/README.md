# meshtastic_exporter

Deploys [memhamwan/meshtastic-prometheus-prometheus-exporter][fork] (our fork of
hacktegic's exporter, extended with LocalStats) beside a `meshtasticd` host as a
docker compose service, and leaves scraping to the Prometheus config (see
`netops_host`'s `prometheus.yml`, job `meshtastic`).

[fork]: https://github.com/memhamwan/meshtastic-prometheus-exporter

Why an exporter at all: the node's LocalStats (noise floor, packet/relay
counters, node counts) only ever travel on the stream to a *connected client* —
the device never broadcasts them, so MQTT-side tooling (MeshInfo, MQTT exporters)
can never see them. The exporter connects to the node's TCP API like a phone
does, requests one reading on connect, then rides the 15-minute stream. See
`SUPPORTED_METRICS.md` in the fork for the metric list.

## Two reach shapes, driven by host_vars

| | how `meshtasticd` runs | `network_mode` | `interface_tcp_addr` |
|---|---|---|---|
| meshtastic.hil | docker compose (`meshtastic-meshtasticd-1`) | joins the external `meshtastic_default` network | `meshtastic-meshtasticd-1` |
| meshtastic.sco (once onboarded) | Debian package on the host | `host` | `127.0.0.1` |

Set in each host's `host_vars` (see `meshtastic.hil` for a working example):

```yaml
meshtastic_exporter_enabled: true
# how the exporter reaches the node's TCP API:
meshtastic_exporter_network_mode: bridge   # or "host"
meshtastic_exporter_networks:              # external docker networks to join (bridge mode)
  - meshtastic_default
meshtastic_exporter_tcp_host: meshtastic-meshtasticd-1   # 127.0.0.1 in host mode
# how Prometheus reaches the exporter's :9464
meshtastic_exporter_publish: "44.34.128.108:9464:9464"   # host mode: not needed (binds directly)
meshtastic_exporter_bind: "0.0.0.0"                      # exporter's own listen address
```

`meshtastic_exporter_publish` should carry the host's LAN IP (the pattern the
node-exporter job already uses), never a wildcard bind on a host whose API is
unauthenticated — the exporter's metrics are read-only, but the port belongs on
the LAN address like everything else this repo monitors.

## Image pinning

`meshtastic_exporter_image` pins a production-verified version
(`ghcr.io/memhamwan/meshtastic-prometheus-exporter:<tag>`); bump deliberately,
like every other container in this repo. Note: a freshly published org GHCR
package is **private by default** — either flip it to public in the org package
settings (matching upstream) or the compose pull on the host needs GHCR
credentials via sops.

## Deploy

```sh
cd ansible
ansible-playbook playbooks/meshtastic_exporter.yml --check --diff
ansible-playbook playbooks/meshtastic_exporter.yml
```

Then verify: `curl <host-lan-ip>:9464/metrics | grep local_stats` and the
`meshtastic` target in `prometheus.memhamwan.net` (basic auth, user `netops`).
