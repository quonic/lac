# Trying a real game under Proton

`make vm-test` runs a Windows program of LAC's own under the machine's Wine
(see [building.md](building.md#testing-in-a-vm)). What a real game under
Proton brings with it, the Steam Linux Runtime container, Proton's scripts,
Steam's overlay, and the files lacd has to hash, shows only on a desktop with
a GPU and Steam. This is the checklist for that run, so that runs on
different machines and months apart can be compared. It uses lacd as the
installed service; nothing from `tests/` runs.

## The game

**Doki Doki Literature Club!**, Steam app **698780**. It is free, Windows-only
on Steam, 350 MB, needs no network once installed, and has not changed since
2017. Valve rates it Playable on the Steam Deck, which runs it under Proton.

For more load, a second run can use **Yu-Gi-Oh! Master Duel**, Steam app
**1449850**: free, Steam Deck Verified, and a 3D game. It needs an internet
connection and an account at first start, and it changes with its updates,
so note its build ID (Properties → Updates) with the results.

## What is needed

- A desktop with a GPU, and Steam installed natively and signed in. Steam
  installed as a Flatpak starts games another way, and is a case of its own.
- LAC built, installed and running as the service, as in
  [installing.md](installing.md):

  ```sh
  make
  sudo make install
  sudo systemctl daemon-reload
  sudo systemctl enable --now lacd
  ```

- A copy of `lac` where the game's container can see it. The container shows
  the home directory, not `/usr/local`:

  ```sh
  mkdir -p ~/lac-proton
  cp /usr/local/bin/lac ~/lac-proton/lac
  ```

- `jq`, for the counts at the end.

Close other games, and anything else that registers with lacd, first.

## Steps

1. Install the game from its store page or with
   `steam steam://install/698780`. In its Properties → Compatibility, tick
   "Force the use of a specific Steam Play compatibility tool" and pick the
   newest Proton that is not Experimental.

2. In Properties → General → Launch options, put:

   ```
   STEAM_COMPAT_LAUNCHER_SERVICE=proton /usr/local/bin/lac run --require %command%
   ```

   `--require` keeps the game from starting if lacd cannot be reached. The
   variable lets step 5 run a command inside the game's container.

3. In a terminal, in the LAC checkout:

   ```sh
   mkdir -p proton-results
   since=$(date '+%Y-%m-%d %H:%M:%S')
   slr=~/.local/share/Steam/steamapps/common/SteamLinuxRuntime_sniper
   { uname -r; git rev-parse HEAD; head -n 3 "$slr/VERSIONS.txt"; } >proton-results/versions.txt
   ```

   Add to `versions.txt` by hand the Proton version (Properties →
   Compatibility) and the Steam client's build (Steam → About Steam).

4. Start the game from Steam. Play for five minutes: start a new game, click
   through the first scenes, open Settings, save, and load the save.

5. While it runs, list the processes, and fetch a report from inside the
   game's container:

   ```sh
   ps -eo pid,ppid,comm,args --forest >proton-results/ps.txt
   nonce=$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')
   "$slr/pressure-vessel/bin/steam-runtime-launch-client" \
       --bus-name=com.steampowered.App698780 -- \
       "$HOME/lac-proton/lac" report 0 "$nonce" >proton-results/report.txt
   build/lac-verify report --nonce "$nonce" <proton-results/report.txt >proton-results/verdict.txt
   echo $?
   ```

   It should print `0`, and the first line of `verdict.txt` should start with
   `{"valid":true,"session":` followed by the game's session (step 7). If its
   `last` is less than its `latest`, the report was too long for one reply,
   which is fine: the rest would come with `lac report <last> <nonce>`.

6. Quit the game from its menu, wait ten seconds, then:

   ```sh
   journalctl -u lacd -o cat --since "$since" >proton-results/records.jsonl
   ```

7. Count what the launch produced:

   ```sh
   cd proton-results
   s=$(jq 'select(.type == "session" and .role == "game") | .session' records.jsonl | tail -n 1)
   # The processes of the session, and the programs they ran.
   jq -r --argjson s "$s" 'select(.kind == "process" and .session == $s) | .change' records.jsonl | sort | uniq -c
   jq -r --argjson s "$s" 'select(.type == "mapping" and .session == $s) | .path' records.jsonl | sort | uniq -c | sort -rn >mappings.txt
   # Mappings without a hash, and executable memory without a file.
   jq -c --argjson s "$s" 'select(.type == "mapping" and .session == $s and .sha256 == null)' records.jsonl
   jq -c --argjson s "$s" 'select(.type == "anon_exec" and .session == $s)' records.jsonl | tail -n 5
   # Events about the session from outside it, and who caused them.
   jq -r --argjson s "$s" 'select(.type == "event" and .session == $s and .kind != "process" and .kind != "exec_map") | "\(.kind) \(.access // "") \(.actor_comm // "")"' records.jsonl | sort | uniq -c
   jq -r --argjson s "$s" 'select(.kind == "exec_map" and .session == $s) | "\(.via) anonymous=\(.anonymous) suppressed=\(.suppressed)"' records.jsonl | sort | uniq -c
   # Gaps in seq, events dropped, and the longest wait between heartbeats
   # (10 s apart when lacd keeps up).
   jq -c -s '[.[] | select(.type == "event") | .seq] | . as $q | [range(1; length) | select($q[.] != $q[. - 1] + 1) | [$q[. - 1], $q[.]]]' records.jsonl
   jq -s '[.[] | select(.type == "heartbeat")] | {dropped: (last | .dropped), longest_s: ([range(1; length) as $i | (.[$i].uptime_ns - .[$i - 1].uptime_ns)] | max / 1e9)}' records.jsonl
   # The largest files lacd hashed.
   jq -r --argjson s "$s" 'select(.type == "mapping" and .session == $s and .sha256 != null) | .path' records.jsonl | sort -u | xargs -d '\n' stat -c '%s %n' | sort -rn | head
   ```

## What to send back

`versions.txt`, `verdict.txt`, and the output of step 7. Keep
`records.jsonl`, `ps.txt` and `report.txt` to yourself unless asked: they hold
the machine's modules, paths with your user name, the TPM's and lacd's keys,
and so identify the machine. `proton-results/` is kept out of git.

## What to compare against

What the scripted test under plain Wine checks: the launcher's session holds
Wine's loader, Wine's server and the game; the game's `.exe` and Wine's
libraries have `mapping` records with hashes; and a process of the session
gets a report that verifies. Under Proton, the session also holds
pressure-vessel, Proton's Python script, and Wine's helper programs (`services.exe`, `winedevice.exe`, `explorer.exe` and
others). A game's `.exe` and DLLs that were linked the usual way, with
sections at 512-byte steps in the file, are copied into memory by Wine and
show as `anon_exec`, not as `mapping` records (see
[known-limits.md](known-limits.md)).

Anything else in the counts, a gap in `seq`, dropped events, or a wait
between heartbeats much longer than 10 s, is a finding: open an issue for
each.
