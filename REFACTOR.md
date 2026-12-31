STATUS:

 * show_ip only prints JSON now.
   * Need to fix formatting.

IN PROGRESS:

Building `asctl` (Term:CLI version) as a Modulino named
`M6::ArpSponge::Asctl::App`.

In the process, working on moving the socket control to use JSON.
This requires both Server and Client changes.

Currently working on Server; then Client, then back to Asctl::App.

Progress:
    Finished Server.pm
    Next is Client.

For now, we still communicate hex IP, flags as integers, etc.
Not sure if we should change that at some point...

DONE:
Moved most of `sbin/arpsponge` code to a Modulino.

Built `M6::ArpSponge::App`, merging code from `arpsponge` and
`M6::ArpSponge::Sponge`.

The "dynamic" get_attr attributes from `M6::ArpSponge::Sponge` are moved
to real object attributes in the `App` module:

    max_arp_age         => max_arp_age
    flood_protection    => flood_protection
    max_pending         => max_pending
    max_rate            => max_arp_rate

## To do

 * Migrate last functions from `sbin/arpsponge` to `M6::ArpSponge::App`.
 * Make sure that `M6::ArpSponge::Control::Server` can handle a `$sponge` that
   is a `M6::ArpSponge::App` object instead of a `M6::ArpSponge::Sponge`.
 * Change control socket communications to use JSON (JSON::MaybeXS).

---

## Migration status

```
plsub() {
    perl -n0E 'print map { "$_\n" } sort (/^\s*sub\s+(\w+)/gm)' "$@"
}
```

```
perl -n0E 'print map { "$_\n" } sort (/^\s*sub\s+(\w+)/gm)' sbin/arpsponge
--
Function                Copied to
------------------------------------------------------------------------------
Main                    M6::ArpSponge::App new_from_cli/setup/run
POD                     M6::ArpSponge::App::Manual
create_control_socket   M6::ArpSponge::App
do_learn                M6::ArpSponge::App
do_probe_pending        M6::ArpSponge::App
do_status               M6::ArpSponge::App write_status
do_sweep                M6::ArpSponge::App _run_sweep
do_timer                M6::ArpSponge::App handle_timer
handle_input            M6::ArpSponge::App
packet_capture_loop     M6::ArpSponge::App
process_pkt             M6::ArpSponge::App
process_signal          M6::ArpSponge::App setup_signal_handlers
reset_timer             M6::ArpSponge::App
start_daemon            M6::ArpSponge::App
update_state            M6::ArpSponge::App
get_arp_table_s         M6::ArpSponge::App
get_ip_state_table_s    M6::ArpSponge::App
get_status_info_s       M6::ArpSponge::App
```

```
perl -n0E 'print map { "$_\n" } sort (/^\s*sub\s+(\w+)/gm)'
 lib/M6/ArpSponge/Sponge.pm
--
Function                Copied to
------------------------------------------------------------------------------
BUILD                   M6::ArpSponge::App
broadcast_s             M6::ArpSponge::App (attr)
clear_state             M6::ArpSponge::App
get_ip                  M6::ArpSponge::App::HostInfo
get_ip_all              M6::ArpSponge::App::HostInfo
get_mac                 M6::ArpSponge::App::HostInfo
gratuitous_arp          M6::ArpSponge::App send_gratuitous_arp
incr_pending            M6::ArpSponge::App
init_all_state          M6::ArpSponge::App
is_my_ip                M6::ArpSponge::App::HostInfo
is_my_ip_s              M6::ArpSponge::App::HostInfo
is_my_network           M6::ArpSponge::App
is_my_network_s         M6::ArpSponge::App
my_ip_s                 M6::ArpSponge::App::HostInfo
my_mac_s                M6::ArpSponge::App::HostInfo
network_s               M6::ArpSponge::App
send_arp                M6::ArpSponge::App send_arp_pkt
send_arp_update         M6::ArpSponge::App
send_query              M6::ArpSponge::App send_arp_who_has
send_reply              M6::ArpSponge::App send_sponge_reply
set_alive               M6::ArpSponge::App
set_dead                M6::ArpSponge::App
set_pending             M6::ArpSponge::App
set_static              M6::ArpSponge::App
state_name              M6::ArpSponge::App
clear_attr              obsolete
del_attr                obsolete
get_attr                obsolete
set_attr                obsolete
```

```
perl -n0E 'print map { "$_\n" } sort (/^\s*sub\s+(\w+)/gm)'
 lib/M6/ArpSponge/App.pm
--
Function                Replaces
------------------------------------------------------------------------------
BUILD                   M6::ArpSponge::Sponge
DEMOLISH                (new)
clear_state             M6::ArpSponge::Sponge
create_control_socket   sbin/arpsponge
do_learn                sbin/arpsponge
do_probe_pending        sbin/arpsponge
do_sweep                sbin/arpsponge
exit_on_signal          sbin/arpsponge process_signal
flush_select_error      (new)
handle_input            sbin/arpsponge
handle_timer            sbin/arpsponge do_timer
incr_pending            M6::ArpSponge::Sponge
init_all_state          M6::ArpSponge::Sponge
is_my_network           M6::ArpSponge::Sponge
is_my_network_s         M6::ArpSponge::Sponge
new_from_cli            sbin/arpsponge Main
open_capture            sbin/arpsponge Main
packet_capture_loop     sbin/arpsponge
process_pkt             sbin/arpsponge
record_select_error     (new)
reset_timer             sbin/arpsponge
run                     sbin/arpsponge Main
_run_sweep              sbin/arpsponge do_sweep
send_arp_pkt            M6::ArpSponge::Sponge send_arp
send_arp_update         M6::ArpSponge::Sponge
send_arp_who_has        M6::ArpSponge::Sponge send_request
send_gratuitous_arp     M6::ArpSponge::Sponge gratuitous_arp
send_sponge_reply       M6::ArpSponge::Sponge send_reply
set_alive               M6::ArpSponge::Sponge
set_dead                M6::ArpSponge::Sponge
set_pending             M6::ArpSponge::Sponge
set_static              M6::ArpSponge::Sponge
setup                   sbin/arpsponge Main
setup_signal_handlers   sbin/arpsponge Main
start_daemon            sbin/arpsponge
state_name              M6::ArpSponge::Sponge
update_state            sbin/arpsponge
version                 (new)
write_status            sbin/arpsponge do_status (in progress)
```
