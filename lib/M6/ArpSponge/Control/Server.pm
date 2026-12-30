##############################################################################
#
# ARP sponge control socket, server side.
#
#   Copyright 2011-2016 AMS-IX B.V.; All rights reserved.
#
#   This module is free software; you can redistribute it and/or
#   modify it under the same terms as Perl itself. See perldoc
#   perlartistic.
#
#   This program is distributed in the hope that it will be useful,
#   but WITHOUT ANY WARRANTY; without even the implied warranty of
#   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
#
#   See the "Copying" file that came with this package.
#
# S.Bakker, 2011
#
###############################################################################
package M6::ArpSponge::Control::Server;

use 5.024;
use warnings;

use Moo;

use M6::ArpSponge::State       qw( :const );
use M6::ArpSponge::UpdateFlags qw( :const );
use M6::ArpSponge::Util        qw( :all );
use M6::ArpSponge::NetPacket   qw( :const );
use M6::ArpSponge::Log         qw( :func :macros );
use M6::ArpSponge::Event       qw( :func :const );
use Time::HiRes                qw( time );

use namespace::clean;

extends 'M6::ArpSponge::Control';

our $VERSION = '0.04';

my %Command_Dispatch = map { $_ => "_cmd_$_" } qw(
    clear_arp clear_ip clear_ip_all
    get_param get_arp get_ip get_status get_log ping quit
    set_queuedepth set_queue_depth
    set_max_rate set_max_arp_rate
    set_max_pending set_learning
    set_proberate set_flood_protection set_dummy
    set_sweep_age set_sweep_sec set_sweep_skip_alive
    set_alive set_dead set_pending set_static
    set_static_mode set_passive_mode
    set_arp_update_flags
    set_log_level set_log_mask
    probe inform
);

sub open_connection {
    my ($self, %arg) = @_;

    my $max_clients = $arg{max_clients} || 5;

    return $self->open_socket(Local => 1, Listen => $max_clients);
}

sub _log_ctl {
    my ($self, $fmt, @args) = @_;
    my $msg = sprintf($fmt, @args);
    event_notice(EVENT_CTL, "[client %d] %s", $self->fh->fileno, $msg);
}

sub _log_crit {
    my ($self, @args) = @_;
    event_crit(EVENT_CTL, @args);
}

sub accept {
    my ($self) = @_;
    my $class = ref $self;

    my $conn_fh = $self->fh->accept()
        or return $self->_set_error($!);

    my $conn = $class->new(fname => $self->fname);
    $conn->_set_fh($conn_fh);
    return $conn->_send_ok("ready");
}

sub _get_request {
    my ($self, %arg) = @_;

    $arg{blocking} = 0 if !exists $arg{blocking};

    my $text = $self->getline(blocking => $arg{blocking});
    return undef if !defined $text;

    my $request = $self->js_decode(
        text => $text,
        type => 'HASH',
        keys => ['action']
    );

    if (!$request) {
        $self->_send_error($self->error);
        $self->_log_ctl("%s", $self->error);
        return;
    }

    my $param = $request->{parameters} //= {};
    if (ref $param ne 'HASH') {
        $self->_send_error("'parameters' expected a JSON object");
        my $t = ref $param || 'SCALAR';
        $self->_log_ctl("'parameters': got a %s instead of a HASH", $t);
        return;
    }

    my $opt = $request->{options} //= {};
    if (ref $opt ne 'HASH') {
        $self->_send_error("'options' expected a JSON object");
        my $t = ref $opt || 'SCALAR';
        $self->_log_ctl("'parameters': got a %s instead of a HASH", $t);
        return;
    }

    return $request;
}

sub _send_response {
    my ($self, $data) = @_;
    return $self->send_data($self->js_encode($data));
}

sub _send_ok {
    my ($self, $data) = @_;

    return $self->_send_response({
        success => !0,
        result  => $data,
    });
}

sub _send_error {
    my ($self, @msg) = @_;
    chomp(my $msg = join('', @msg));
    return $self->_send_response(
        success => !1,
        error   => $msg,
    );
}

# $obj->send_log($msg, ...);
#
#   Send a LOG message to the client, prefixed by a timestamp
#   and the server PID.
#
sub send_log {
    my ($self, @args) = @_;
    chomp(my $log  = join('', @args));
    my $tstamp = time;
    my @log = map {
        { time => $tstamp, pid => $$, msg => $_ }
    } split(/\n/, $log);

    return $self->_send_response({ log => $_ }) foreach @log;
}

###############################################################################
# $success = $conn->handle_request($sponge);
#
#    Read a command from the client on $conn and handle it, calling
#    the appropriate operations on $sponge.
#    Return true if the communication succeeded, false if it
#    failed (e.g. remote end disconnected).
#
sub handle_request {
    my ($self, $sponge, %arg) = @_;

    my $request = $self->_get_request(blocking => 0) or return;

    my $action = $request->{action};

    my $sub_name = $Command_Dispatch{lc $action};
    if (!$sub_name) {
        $self->_log_ctl("unknown action '%s'", $action);
        $self->_send_error("unknown action");
        return;
    }
    if (!$self->can($sub_name)) {
        # We forgot to implement something.
        $self->_log_crit("FIXME: $action -> $sub_name not implemented!");
        return $self->_send_error("FIXME: $action not implemented!");
    }

    my $retval = eval {
        $self->$sub_name($sponge, $request);
    };

    if ($@) {
        $self->send_log("INTERNAL ERROR: $@");
        $self->_send_error("INTERNAL ERROR");
        return 1;
    }
    return $retval;
}

############################################################################
# COMMAND CALLBACK
############################################################################

# $success = $conn->cmd_quit($sponge, $request);
sub _cmd_quit {
    my ($self, $sponge, $request) = @_;
    $self->_log_ctl("%s", $request->{action});
    $self->_send_ok("bye");
    return;
}

sub _cmd_ping {
    my ($self, $sponge, $request) = @_;

    $self->_log_ctl("%s", $request->{action});
    return $self->_send_ok({ pid => $$ });
}

sub _cmd_get_status {
    my ($self, $sponge, $request) = @_;

    $self->_log_ctl("%s", $request->{action});

    my $now = time;
    return $self->_send_ok({
        id         => LOG_IDENT,
        pid        => $$,
        version    => $sponge->version,
        date       => $now,
        started    => $sponge->start_time,
        network    => $sponge->network,
        prefixlen  => $sponge->prefixlen,
        interface  => $sponge->device,
        ip         => $sponge->my_ip,
        mac        => $sponge->my_mac,
        next_sweep => $sponge->next_sweep_at,
        learning   => $sponge->learn_time,
    });
}

sub _cmd_get_param {
    my ($self, $sponge, $request) = @_;

    $self->_log_ctl("%s", $request->{action});

    my $s = $sponge;
    return $self->_send_ok({
        queue_depth      => $s->queue_depth,
        max_rate         => $s->max_arp_rate,
        flood_protection => $s->flood_protection,
        max_pending      => $s->max_pending,
        sweep_period     => $s->sweep_sec,
        sweep_age        => $s->sweep_age,
        sweep_skip_alive => $s->sweep_skip_alive,
        proberate        => $s->probe_rate,
        learning         => $s->learn_time,
        dummy            => $s->dummy_mode   != 0,
        passive          => $s->passive_mode != 0,
        static           => $s->static_mode  != 0,
        arp_update_flags => $s->arp_update_flags,
        log_level        => $s->log_level,
        log_mask         => $s->log_mask,
        #arp_update_flags => [update_flags_to_string($s->arp_update_flags)],
        #log_level        => log_level_to_string($s->log_level),
        #log_mask         => event_mask_to_string($s->log_mask),
    });
}

sub _cmd_get_log {
    my ($self, $sponge, $request) = @_;

    my $count_list = $self->_check_int_param(
        key       => 'count',
        request   => $request,
        count_min => 1,
        count_max => 1,
        min       => 0,
    ) or return;

    my $count = $count_list->[0];

    $self->_log_ctl("%s count=%d", $request->{action}, $count);

    my $buffer = get_log_buffer();
    my $nlines = scalar $buffer->@*;
    if ($nlines < 1) {
        return $self->_send_ok([]);
    }
    my $start  = ($count == 0 || $count > $nlines) ? 0 : $nlines-$count;
    my @output = map {
        { time => $_[0], pid => $$, msg => $_[1] }
    } $buffer->[$start .. $nlines-1];
    return $self->_send_ok(\@output);
}

sub _cmd_get_ip {
    my ($self, $sponge, $request) = @_;

    my $states = $sponge->state_table;
    my $queue  = $sponge->queue;

    my $ip_list = $self->_check_hex_ip_param(
        key     => 'ip',
        sponge  => $sponge,
        request => $request,
    ) or return;

    if (!$ip_list->@*) {
        $ip_list = [ sort keys $states->%* ];
    }

    $self->_log_ctl("%s [arg_count=%d]",
                    $request->{action}, scalar $ip_list->@*);

    my @output = ();
    for my $ip (sort { $a cmp $b } $ip_list->@*) {
        my $state = $states->{$ip};
        next if !defined $state;
        push @output, {
            'ip'            => $ip,
            'state'         => $sponge->state_name($state),
            'queue'         => $queue->depth($ip),
            'rate'          => $queue->rate($ip),
            'state_changed' => $sponge->get_state_mtime($ip),
            'last_queried'  => $sponge->get_state_atime($ip),
        };
    }
    return $self->_send_ok(\@output);
}

sub _cmd_get_arp {
    my ($self, $sponge, $request) = @_;

    my $arp_table = $sponge->arp_table;

    my $ip_list = $self->_check_hex_ip_param(
        key     => 'ip',
        sponge  => $sponge,
        request => $request,
    ) or return;

    if (!$ip_list->@*) {
        $ip_list = [ $arp_table->ip_list() ];
    }

    my @output = ();

    $self->_log_ctl("%s [arg_count=%d]",
                    $request->{action}, scalar $ip_list->@*);

    for my $ip (sort { $a cmp $b } $ip_list->@*) {
        my @entry = $arp_table->lookup_ip($ip);
        my ($mac, $mtime) = @entry ? @entry : (ETH_ADDR_NONE, 0);
        push @output, {
            'ip'          => $ip,
            'mac'         => $mac,
            'mac_changed' => $mtime,
        };
    }

    return $self->_send_ok(\@output);
}

sub _cmd_clear_arp {
    my ($self, $sponge, $request) = @_;

    my $ip_list = $self->_check_hex_ip_param(
        key     => 'ip',
        sponge  => $sponge,
        request => $request,
        count_min => 1,
        count_max => 1,
    ) or return;

    my $arp_table = $sponge->arp_table;
    my $action = $request->{action};
    for my $ip ($ip_list->@*) {
        $self->_log_ctl("%s ip=%s", $action, hex2ip($ip));
        $arp_table->clear_ip($ip);
    }
    return $self->_send_ok();
}

sub _cmd_clear_ip_all {
    my ($self, $sponge, $request) = @_;

    $self->_log_ctl("%s", $request->{action});
    $sponge->init_all_state();
    return $self->_send_ok();
}

sub _cmd_clear_ip {
    my ($self, $sponge, $request) = @_;

    my $ip_list = $self->_check_hex_ip_param(
        key       => 'ip',
        sponge    => $sponge,
        request   => $request,
        count_min => 1,
    ) or return;

    my $action = $request->{action};
    for my $ip ($ip_list->@*) {
        $self->_log_ctl("%s ip=%s", $action, hex2ip($ip));
        $sponge->clear_state($ip);
    }
    return $self->_send_ok();
}

sub _cmd_set_pending {
    my ($self, $sponge, $request) = @_;

    my $ip_list = $self->_check_hex_ip_param(
        key       => 'ip',
        sponge    => $sponge,
        request   => $request,
        count_min => 1,
        count_max => 1,
    ) or return;

    my $state_list = $self->_check_int_param(
        key       => 'pending',
        request   => $request,
        count_min => 1,
        count_max => 1,
        min       => 0,
        max       => $sponge->max_pending,
    ) or return;

    my $ip    = $ip_list->[0];
    my $state = $state_list->[0];

    $self->_log_ctl("%s ip=%s pending=%s", $request->{action},
                    hex2ip($ip), $sponge->state_name($state));

    my $old_s = $sponge->state_name($sponge->get_state($ip));

    $state = $sponge->set_pending($ip, PENDING($state));
    my $new_s = $sponge->state_name($state);
    my $rate = sprintf("%0.1f", $sponge->queue->rate($ip) // 0.0);

    return $self->_send_ok({
        ip        => $ip,
        old_state => $old_s,
        new_state => $new_s,
        rate      => $rate
    });
}

sub _cmd_set_static {
    my ($self, $sponge, $request) = @_;

    my $ip_list = $self->_check_hex_ip_param(
        key       => 'ip',
        sponge    => $sponge,
        request   => $request,
        count_min => 1,
        count_max => 1,
    ) or return;

    my $ip = $ip_list->[0];

    $self->_log_ctl("%s ip=%s", $request->{action}, hex2ip($ip));

    my $old_s = $sponge->state_name($sponge->get_state($ip));
    $sponge->set_static($ip);
    my $new_s = $sponge->state_name(STATIC());
    my $rate = sprintf("%0.1f", $sponge->queue->rate($ip) // 0.0);
    return $self->_send_ok({
        ip        => $ip,
        old_state => $old_s,
        new_state => $new_s,
        rate      => $rate
    });
}

sub _cmd_set_dead {
    my ($self, $sponge, $request) = @_;

    my $ip_list = $self->_check_hex_ip_param(
        key       => 'ip',
        sponge    => $sponge,
        request   => $request,
        count_min => 1,
        count_max => 1,
    ) or return;

    my $ip = $ip_list->[0];

    $self->_log_ctl("%s ip=%s", $request->{action}, hex2ip($ip));

    my $old_s = $sponge->state_name($sponge->get_state($ip));
    $sponge->set_dead($ip);
    my $new_s = $sponge->state_name(DEAD());
    my $rate = sprintf("%0.1f", $sponge->queue->rate($ip) // 0.0);
    return $self->_send_ok({
        ip        => $ip,
        old_state => $old_s,
        new_state => $new_s,
        rate      => $rate
    });
}

sub _cmd_set_alive {
    my ($self, $sponge, $request) = @_;

    my $ip_list = $self->_check_hex_ip_param(
        key       => 'ip',
        sponge    => $sponge,
        request   => $request,
        count_min => 1,
        count_max => 1,
    ) or return;

    my $ip = $ip_list->[0];

    $self->_log_ctl("%s ip=%s", $request->{action}, hex2ip($ip));

    my $old_s = $sponge->state_name($sponge->get_state($ip));
    my ($mac) = $sponge->set_alive($ip);
    my $new_s = $sponge->state_name($sponge->get_state($ip));
    my $rate = sprintf("%0.1f", $sponge->queue->rate($ip) // 0.0);

    return $self->_send_ok({
        ip        => $ip,
        old_state => $old_s,
        new_state => $new_s,
        mac       => $mac,
        rate      => $rate
    });
}

*_cmd_set_queuedepth = \&_cmd_set_queue_depth;
sub _cmd_set_queue_depth {
    my ($self, $sponge, $request) = @_;

    my $max_list = $self->_check_int_param(
        key       => 'queue_depth',
        request   => $request,
        count_min => 1,
        count_max => 1,
        min       => 1,
    ) or return;

    my $max = $max_list->[0];

    $self->_log_ctl("%s queue_depth=%d", $request->{action}, $max);
    my $old = $sponge->queue_depth();
    $sponge->queue_depth($max);
    my $new = $sponge->queue_depth();
    return $self->_send_ok({ old => $old, new => $new });
}

sub _cmd_set_log_level {
    my ($self, $sponge, $request) = @_;

    my $level_list = $self->_check_int_param(
        key       => 'log_level',
        request   => $request,
        count_min => 1,
        count_max => 1,
        min       => LOG_EMERG,
        max       => LOG_DEBUG,
    ) or return;

    my $level = $level_list->[0];

    $self->_log_ctl("%s log_level=%d", $request->{action}, $level);

    my $old = log_level($level);
    return $self->_send_ok({ old => $old, new => $level });
}

sub _cmd_set_log_mask {
    my ($self, $sponge, $request) = @_;

    my $mask_list = $self->_check_int_param(
        key       => 'log_mask',
        request   => $request,
        count_min => 1,
        count_max => 1,
        min       => EVENT_NONE,
        max       => EVENT_ALL,
    ) or return;

    my $mask = $mask_list->[0];

    $self->_log_ctl("%s log_mask=0x%06x", $request->{action}, $mask);

    my $old = event_mask($mask);
    return $self->_send_ok({ old => $old, new => $mask });
}

sub _cmd_set_learning {
    my ($self, $sponge, $request) = @_;

    my $time_list = $self->_check_int_param(
        key       => 'learn_time',
        request   => $request,
        count_min => 1,
        count_max => 1,
        min       => 0,
    ) or return;

    my $time = $time_list->[0];

    $self->_log_ctl("%s learn_time=%d", $request->{action}, $time);

    my $old = $sponge->learn_time;
    $sponge->learn_time($time);
    my $new = $sponge->learn_time;
    return $self->_send_ok({ old => $old, new => $new });
}

sub _cmd_set_max_pending {
    my ($self, $sponge, $request) = @_;

    my $max_list = $self->_check_int_param(
        key       => 'max_pending',
        request   => $request,
        count_min => 1,
        count_max => 1,
        min       => 1,
    ) or return;

    my $max = $max_list->[0];

    $self->_log_ctl("%s max_pending=%d", $request->{action}, $max);

    my $old = $sponge->max_pending();
    $sponge->max_pending($max);
    my $new = $sponge->max_pending();
    return $self->_send_ok({ old => $old, new => $new });
}

sub _cmd_set_arp_update_flags {
    my ($self, $sponge, $request) = @_;

    my $flag_list = $self->_check_int_param(
        key       => 'update_flags',
        request   => $request,
        count_min => 1,
        count_max => 1,
        min       => ARP_UPDATE_NONE,
        max       => ARP_UPDATE_ALL,
    ) or return;

    my $flags = $flag_list->[0];

    $self->_log_ctl("%s update_flags=0x%02x", $request->{action}, $flags);

    my $old = $sponge->arp_update_flags;
    $flags &= ARP_UPDATE_ALL; # Sanitise.
    $sponge->arp_update_flags($flags);
    return $self->_send_ok({ old => $old, new => $flags });
}

sub _cmd_set_sweep_sec {
    my ($self, $sponge, $request) = @_;

    my $sec_list = $self->_check_int_param(
        key       => 'sweep_sec',
        request   => $request,
        count_min => 1,
        count_max => 1,
        min       => 0,
    ) or return;

    my $sec = $sec_list->[0];

    $self->_log_ctl("%s sweep_sec=%d", $request->{action}, $sec);

    my $old = $sponge->sweep_sec;
    $sponge->sweep_sec($sec);
    my $new = $sponge->sweep_sec;
    return $self->_send_ok({ old => $old, new => $new });
}

sub _cmd_set_sweep_age {
    my ($self, $sponge, $request) = @_;

    my $age_list = $self->_check_int_param(
        key       => 'sweep_age',
        request   => $request,
        count_min => 1,
        count_max => 1,
        min       => 1,
    ) or return;

    my $age = $age_list->[0];

    $self->_log_ctl("%s sweep_age=%d", $request->{action}, $age);

    my $old = $sponge->sweep_age;
    $sponge->sweep_age($age);
    my $new = $sponge->sweep_age;
    return $self->_send_ok({ old => $old, new => $new });
}

sub _cmd_set_sweep_skip_alive {
    my ($self, $sponge, $request) = @_;

    my $bool_list = $self->_check_bool_param(
        key       => 'skip_alive',
        request   => $request,
        count_min => 1,
        count_max => 1,
    ) or return;

    my $bool = $bool_list->[0];

    $self->_log_ctl("%s skip_alive=%d", $request->{action}, $bool);

    my $old = $sponge->sweep_skip_alive;
    $sponge->sweep_skip_alive($bool);
    my $new = $sponge->sweep_skip_alive;
    return $self->_send_ok({ old => $old, new => $new });
}

sub _cmd_set_dummy {
    my ($self, $sponge, $request) = @_;

    my $bool_list = $self->_check_bool_param(
        key       => 'dummy_mode',
        request   => $request,
        count_min => 1,
        count_max => 1,
    ) or return;

    my $bool = $bool_list->[0];

    $self->_log_ctl("%s dummy_mode=%d", $request->{action}, $bool);

    my $old = $sponge->is_dummy;
    $sponge->is_dummy($bool);
    my $new = $sponge->is_dummy;
    return $self->_send_ok({ old => $old, new => $new });
}

sub _cmd_set_static_mode {
    my ($self, $sponge, $request) = @_;

    my $bool_list = $self->_check_bool_param(
        key       => 'static_mode',
        request   => $request,
        count_min => 1,
        count_max => 1,
    ) or return;

    my $bool = $bool_list->[0];

    $self->_log_ctl("%s static_mode=%d", $request->{action}, $bool);

    my $old = $sponge->static_mode;
    $sponge->static_mode($bool);
    my $new = $sponge->static_mode;
    return $self->_send_ok({ old => $old, new => $new });
}

sub _cmd_set_passive_mode {
    my ($self, $sponge, $request) = @_;

    my $bool_list = $self->_check_bool_param(
        key       => 'passive_mode',
        request   => $request,
        count_min => 1,
        count_max => 1,
    ) or return;

    my $bool = $bool_list->[0];

    $self->_log_ctl("%s passive_mode=%d", $request->{action}, $bool);

    my $old = $sponge->passive_mode;
    $sponge->passive_mode($bool);
    my $new = $sponge->passive_mode;
    return $self->_send_ok({ old => $old, new => $new });
}

*_cmd_set_max_rate = \&_cmd_set_max_arp_rate;
sub _cmd_set_max_arp_rate {
    my ($self, $sponge, $request) = @_;

    my $rate_list = $self->_check_float_param(
        key       => 'max_arp_rate',
        request   => $request,
        count_min => 1,
        count_max => 1,
        min       => 0,
        inclusive => 0,
    ) or return;

    my $rate = $rate_list->[0];

    $self->_log_ctl("%s max_arp_rate=%f", $request->{action}, $rate);

    my $old = $sponge->max_arp_rate();
    $sponge->max_arp_rate($rate);
    my $new = $sponge->max_arp_rate();
    return $self->_send_ok({ old => $old, new => $new });
}

sub _cmd_set_flood_protection {
    my ($self, $sponge, $request) = @_;

    my $rate_list = $self->_check_float_param(
        key       => 'flood_protection',
        request   => $request,
        count_min => 1,
        count_max => 1,
        min       => 0,
        inclusive => 0,
    ) or return;

    my $rate = $rate_list->[0];

    $self->_log_ctl("%s flood_protection=%f", $request->{action}, $rate);

    my $old = $sponge->flood_protection();
    $sponge->flood_protection($rate);
    my $new = $sponge->flood_protection();
    return $self->_send_ok({ old => $old, new => $new });
}

*_cmd_set_proberate = \&_cmd_set_probe_rate;
sub _cmd_set_probe_rate {
    my ($self, $sponge, $request) = @_;

    my $rate_list = $self->_check_float_param(
        key       => 'probe_rate',
        request   => $request,
        count_min => 1,
        count_max => 1,
        min       => 0,
        inclusive => 0,
    ) or return;

    my $rate = $rate_list->[0];

    my $newsleep = 1.0 / $rate;

    $sponge->_log_ctl("%s probe_rate=%f (probe_sleep=%0.2fms)",
                        $request->{action}, $rate, $newsleep*1000);

    my $old = $sponge->probe_rate;
    $sponge->probe_rate($rate);
    my $new = $sponge->probe_rate;
    return $self->_send_ok({ old => $old, new => $new });
}

sub _cmd_inform {
    my ($self, $sponge, $request) = @_;

    my $target_list = $self->_check_hex_ip_param(
        key       => 'target_ip',
        sponge    => $sponge,
        request   => $request,
        count_min => 1,
        count_max => 1,
    ) or return;

    my $about_list = $self->_check_hex_ip_param(
        key       => 'about_ip',
        sponge    => $sponge,
        request   => $request,
        count_min => 1,
        count_max => 1,
    ) or return;

    my $ip1 = $target_list->[0];
    my $ip2 = $about_list->[0];

    $self->_log_ctl("%s target_ip=%s about_ip=%s", $request->{action},
                    hex2ip($ip1), hex2ip($ip2));

    my ($mac1, $time1) = $sponge->arp_table->lookup_ip($ip1);
    if (!defined $mac1 || $mac1 eq ETH_ADDR_NONE) {
        $self->_log_ctl("%s: no MAC address available for target_ip=%s",
                        $request->{action}, hex2ip($ip1));
        $self->_send_error(hex2ip($ip1), ": no MAC address available");
        return 1;
    }

    my ($mac2, $time2);
    my $state = $sponge->get_state($ip2);
    if (defined $state && $state == DEAD()) {
        # IP address is DEAD, so update the neighbor's cache to point to us.
        $mac2 = $sponge->my_mac; # Try _our_ address..
    }
    else {
        ($mac2, my $time2) = $sponge->arp_table->lookup_ip($ip2);
        if (!defined $mac2 || $mac2 eq ETH_ADDR_NONE) {
            $self->_log_ctl("%s: no MAC address available for about_ip=%s",
                            $request->{action}, hex2ip($ip2));
            $self->_send_error(hex2ip($ip2), ": no MAC address available");
            return 1;
        }
    }

    $sponge->send_arp_update(
        sha => $mac2, spa => $ip2,
        tha => $mac1, tpa => $ip1,
        tag => '[asctl] ',
    );
    return $self->_send_ok({
        sha    => $mac2,
        spa    => $ip2,
        tha    => $mac1,
        tpa    => $ip1,
        status => 'update sent',
    });
}

sub _cmd_probe {
    my ($self, $sponge, $request) = @_;

    my $ip_list = $self->_check_hex_ip_param(
        key       => 'ip',
        sponge    => $sponge,
        request   => $request,
        count_min => 1,
        count_max => 1,
    ) or return;
    my $ip = $ip_list->[0];

    $self->_log_ctl("%s %s", $request->{action}, hex2ip($ip));

    $sponge->send_arp_who_has($ip);
    return $self->_send_ok("[ip=$ip] query sent");
}

############################################################################
# PARAMETER CHECKING
############################################################################

sub _get_param {
    my ($self, %arg) = @_;

    my ($request, $key, $count_min, $count_max)
        = @arg{qw( request key count_min count_max )};

    my $param = $request->{parameters};

    my $val_list = $param->{$key} // [];
    my $param_type = ref $val_list;

    if ($param_type eq '') {
        $val_list = [$val_list];
    }
    elsif ($param_type ne 'ARRAY') {
        $self->_log_ctl("%s: invalid '%s' parameter type '%s'",
                        $request->{action}, $key, $param_type);
        return $self->_send_error("invalid '$key' parameter type");
    }

    if (defined $count_min && $count_min >= 0) {
        if ($val_list->@* < $count_min) {
            $self->_log_ctl("%s: not enough '%s' parameters (%d < %d)",
                            $request->{action}, $key,
                            scalar $val_list->@*, $count_min);
            return $self->_send_error("not enough '$key' parameters");
        }
    }

    if (defined $count_max && $count_max >= 0) {
        if ($val_list->@* > $count_max) {
            $self->_log_ctl("%s: too many '%s' parameters (%d > %d)",
                            $request->{action}, $key,
                            scalar $val_list->@*, $count_max);
            return $self->_send_error("too many '$key' parameters");
        }
    }
    return $val_list;
}

# Check whether the request's parameters contain an 'ip' key.
# If so, check that it is either a scalar or a list. Each element
# must be a valid hex-ip in the sponge's network prefix.
#
# Valid IPs are pushed onto the $ip_list_ref list.
#
# Returns 1 on success, undef on failure.
#
sub _check_hex_ip_param {
    my ($self, %arg) = @_;

    my ($sponge, $request, $key, $result, $count_min, $count_max)
        = @arg{qw( sponge request key result count_min count_max )};

    my $ip_param = $self->_get_param(
        %arg{qw( request key count_min count_max )}
    ) or return;

    my @result;
    while (my ($i, $ip_hex) = each $ip_param->@*) {
        my $ip = hex2ip($ip_hex);
        if (!$ip) {
            $self->_log_ctl("%s: invalid '%s' parameter #%d '%s'",
                            $request->{action}, $key, $i, $ip_hex);
            return $self->_send_error("invalid '$key' parameter #$i");
        }
        if (
            !hex_addr_in_net($ip_hex, $sponge->network, $sponge->prefixlen)
        ) {
            $self->_log_ctl(
                    "%s: '%s' parameter #%d '%s' out of range (%s/%d)",
                    $request->{action}, $key,
                    $i, $$ip_hex, $sponge->network, $sponge->prefixlen);
            return $self->_send_error("'$key' parameter #$i out of range");
        }
        push @result, $ip_hex;
    }
    return \@result;
}

sub _check_int_param {
    my ($self, %arg) = @_;
    my ($request, $key, $count_min, $count_max, $min, $max)
        = @arg{qw( request key count_min count_max min max )};

    my $int_param = $self->_get_param(
        %arg{qw( request key count_min count_max )}
    ) or return;

    my @result;
    while (my ($i, $str) = each $int_param->@*) {
        my $err = '';
        my $val = is_valid_int(
            $str,
            -err => \$err,
            -min => $min,
            -max => $max
        );
        if (!defined $val) {
            $self->_log_ctl("%s: invalid '%s' parameter #%d '%s': %s",
                        $request->{action}, $key, $i, $str, $err);
            return $self->_send_error("bad '$key' parameter");
        }
        push @result, $val;
    }
    return \@result;
}

sub _check_float_param {
    my ($self, %arg) = @_;
    my ($request, $key, $count_min, $count_max, $min, $max, $inclusive)
        = @arg{qw( request key count_min count_max min max inclusive )};

    my $int_param = $self->_get_param(
        %arg{qw( request key count_min count_max )}
    ) or return;

    my @result;
    while (my ($i, $str) = each $int_param->@*) {
        my $err = '';
        my $val = is_valid_float(
            $str,
            -err       => \$err,
            -min       => $min,
            -max       => $max
            -inclusive => $inclusive,
        );
        if (!defined $val) {
            $self->_log_ctl("%s: invalid '%s' parameter #%d '%s': %s",
                        $request->{action}, $key, $i, $str, $err);
            return $self->_send_error("bad '$key' parameter");
        }
        push @result, $val;
    }
    return \@result;
}

sub _check_bool_param {
    my ($self, %arg) = @_;
    my ($request, $key, $count_min, $count_max)
        = @arg{qw( request key count_min count_max min max )};

    my $bool_param = $self->_get_param(
        %arg{qw( request key count_min count_max )}
    ) or return;

    my @result;
    while (my ($i, $val) = each $bool_param->@*) {
        my $err = '';
        my $bool = is_valid_bool($val, -err => \$err);
        if (!defined $bool) {
            $self->_log_ctl("%s: invalid '%s' parameter #%d '%s': %s",
                        $request->{action}, $key, $i, $val, $err);
            return $self->_send_error("bad '$key' parameter");
        }
        push @result, $val;
    }
    return \@result;
}

1;

__END__

=pod

=head1 NAME

M6::ArpSponge::Control::Server - server implementation for arpsponge control

=head1 SYNOPSIS

 use M6::ArpSponge::Control::Server;

 $server = M6::ArpSponge::Control::Server->new(fname => $socket_file);
 
 $sock_fh = $server->open_connection(max_clients => 5);

 $conn = $server->accept();

 if (!$conn->handle_request($sponge)) {;
    print STDERR "Client disconnected\n";
    $conn->close;
 }

=head1 DESCRIPTION

This module implements the server side of the
L<arpsponge(1)|arpsponge>
control connection.

The
C<M6::ArpSponge::Control::Server>
class is designed with single-threaded servers in mind that use a
C<select()> loop to detect input on a socket. Hence, the default
I/O mode on these objects is non-blocking.

=head1 CONSTRUCTORS

=over

=item B<new>
X<new>

    $OBJ = M6::ArpSponge::Control::Server->new(fname => Str);

Creates a new control socket instance for the server end.
Note that the underlying socket has not been opened yet,
so nothing useful can be done with the object at this point,
other than call L<fname()|/fname> or
L<open_connection()|/open_connection>.

=back

=head1 METHODS

=over

=item B<open_connection>
X<open_connection>

    $FH = $OBJ->open_connection(max_clients => Int);

Opens the server socket on I<$OBJ>'s B<fname()|/fname> and
stores the socket handle in the object's L<fh()|/fh> attribute.
Returns the socket handle.

On error, returns C<undef> and sets the module's error field.

=item B<accept>
X<accept>

    $CONN = $OBJ->accept();

Accepts a connection on the socket.
Sends a prompt to the client and returns the
B<M6::ArpSponge::Control::Server> reference to handle that client.

=item B<handle_request>
X<handle_request>

    $HASH = $OBJ->handle_request(I<$SPONGE>);

Read a request from the server's socket and handle it
by calling the appropriate methods on the
L<M6::ArpSponge::App(3perl)|M6::ArpSponge::App.3perl>
I<$SPONGE> object.

Each request is a JSON object on a single line, containing
an C<action> key.

The read operation is I<non-blocking>, i.e. it
is assumed that the caller has already checked that there
is input available (via B<select()>, for instance).

Returns true if the request was handled and a response
was sent successfully, otherwise returns false (indicating
that the connection should be closed).

=item B<send_log>
X<send_log>

    $BOOL = $OBJ->send_log(I<$STR>, ...);

Send a JSON "log" message to the remote end:

    { log => $TEXT }

Where I<$TEXT> is the concatenation of all I<$STR> arguments.

Returns true on success, false on failure.

=back

=head1 EXAMPLE

See the L</SYNOPSIS> section.

=head1 SEE ALSO

L<arpsponge>(1)|arpsponge>,
L<asctl>(1)|asctl>,
L<IO::Socket(3perl)|IO::Socket.3perl>,
L<M6::ArpSponge::App>(3perl)|M6::ArpSponge::App.3perl>.
L<M6::ArpSponge::Control(3perl)|M6::ArpSponge::Control.3perl>,
L<M6::ArpSponge::Control::Client>(3perl)|M6::ArpSponge::Control::Client.3perl>,

=head1 AUTHORS

Steven Bakker at AMS-IX (steven.bakker@ams-ix.net).

=head1 COPYRIGHT

Copyright 2011-2016, AMS-IX B.V.
Distributed under GPL and the Artistic License 2.0.

=cut
