# Watch the whole network

Logs only tell what reaches one server. To see everything that crosses your network, Atalaya uses [Suricata](https://suricata.io), which reads every packet. Suricata is the eyes; Atalaya decides, joins its alerts with what the logs say, tells you and blocks.

## What you gain

- Attacks by any protocol, and attacks in the body of a request, a cookie or a header, which no log keeps.
- **Computers of yours that behave as if they had malware**, and computers of yours that attack others. They raise an alarm.
- Who tries many doors of your network.
- The 54 rules and the 38,400 published flaws on every website of the network that does not use HTTPS, without touching its server.

## Put it in the right place

Suricata sees the traffic of the computer where it runs. For a whole network, install it in the computer that connects that network to the Internet, or connect it to a port of the switch that copies all the traffic (a mirror or SPAN port).

**HTTPS.** Nobody can read it from outside. Atalaya reads the log of the web server, which has already decrypted it. If a proxy such as nginx receives HTTPS and talks without encryption to your application, let Suricata listen there too: in the same computer that interface is called `lo`.

## Start

On Debian or Ubuntu, with the name of your interface instead of `eth0`:

```text
sudo apt install suricata
sudo suricata-update
sudo nano /etc/suricata/suricata.yaml      # HOME_NET: your networks; af-packet, interface: eth0
sudo systemctl restart suricata
python3 -m atalaya watch network:
```

`network:` reads `/var/log/suricata/eve.json`. If yours is in another place, write `network:/path/eve.json`; if it is in another computer, `ssh://gateway/var/log/suricata/eve.json`. To see it in the panel, use the same words with `panel`.

Your public addresses count as yours if this computer has them. Say the others with `ATALAYA_HOME="198.51.100.0/24"`.

## Block

With `--block`, Atalaya also closes the way to what is behind this computer: the rest of the network, and the containers.

- One request is never enough, even if it raises ten alerts. It blocks at the third one in ten minutes.
- It does not block an address that could be false, such as the one of a lonely packet, nor who says it is a browser.
- It never blocks a computer of yours: it raises an alarm, and you decide.

## Stop an attack before it arrives

Atalaya blocks after the first requests. Suricata can also stop each one before it arrives, if the traffic goes through it. Try it first in a network where a mistake does no harm: a wrong rule cuts good traffic.

1. Choose what to cut in `/etc/suricata/drop.conf`, and run `sudo suricata-update` again:

```text
re:classtype:web-application-attack
re:classtype:attempted-admin
re:classtype:trojan-activity
```

2. Send the traffic through Suricata, with a file for `nft -f`:

```text
table inet ips {
  chain forward {
    type filter hook forward priority 10; policy accept;
    queue num 0 bypass
  }
}
```

3. Start Suricata with `-q 0` instead of `-i eth0`.

`bypass` keeps the network working if Suricata stops. Atalaya goes on reading the same file.

## What we tested

With Suricata 8.0.9 and 53,338 open rules, in an isolated network with an attacker, a neighbour, a server and an infected computer:

| Test | Result |
|---|---|
| A computer that calls a known malware server name | Alarm, with the name of the computer |
| A computer that attacks the server of its own network | Alarm |
| An attack in the body of a request, and others in the headers | Noticed at the first one, blocked before the fourth. The neighbour kept entering |
| The same attacks with Suricata in the way | None of the three reached the server. Normal requests did |
| Suricata stopped | The network kept working |

A large network needs a fast computer for Suricata: it used 604 MB of memory without traffic to speak of. Look at `capture.kernel_drops` in its statistics, because what it drops, nobody sees.
