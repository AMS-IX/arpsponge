# Modulino for asctl.

package M6::ArpSponge::Asctl::App;

use 5.024;
use warnings;
use open qw( :std :encoding(UTF-8) );

use Moo;
use Types::Standard     qw( Bool HashRef InstanceOf Int
                            Maybe Num Object Str );

use Data::Dump          qw( dump );
use FindBin;
use Getopt::Long        qw( GetOptionsFromArray :config bundling );
use JSON::MaybeXS;
use List::Util          qw( max );
use NetAddr::IP;
use Pod::Find           qw( pod_where );
use Pod::Usage;
use POSIX               qw( floor );
use Term::CLI;
use Term::CLI::L10N;
use Time::HiRes         qw( time sleep );
use YAML::PP;

use M6::ArpSponge::Asctl::App::Settings;
use M6::ArpSponge::Asctl::Arg::IP_Range;
use M6::ArpSponge::Asctl::Arg::IP_Filter;
use M6::ArpSponge::Asctl::Arg::Arp_Update_Flags;
use M6::ArpSponge::Asctl::Arg::Log_Event_Mask;
use M6::ArpSponge::Asctl::Arg::Log_Level;
use M6::ArpSponge::Asctl::Arg::MAC_Address;
use M6::ArpSponge::Control::Client;
use M6::ArpSponge::Defaults;
use M6::ArpSponge::State qw( :all );
use M6::ArpSponge::Util qw( hex2ip hex2mac ip2hex mac2hex format_time );

use constant FALSE  => !1;
use constant TRUE   => !0;

my %ATTR_TYPE = (
    ( map { $_ => $_    } qw( arp_update_flags log_level log_mask state ) ),
    ( map { $_ => 'ip'  } qw( ip tpa spa network ) ),
    ( map { $_ => 'mac' } qw( mac tha sha ) ),
    ( map { $_ => 'boolean' } qw(
        dummy passive static sweep_skip_alive
    ) ),
    ( map { $_ => 'int' } qw(
        learning max_pending pid prefixlen proberate
        queue queue_depth sweep_age sweep_period
        tm_date tm_last_queried tm_mac_changed
        tm_next_sweep tm_started tm_state_changed
        raw_arp_update_flags
        raw_log_level
        raw_log_mask
        raw_boolean
        raw_sweep_skip_alive
        raw_static
        raw_dummy
        raw_passive
    ) ),
    ( map { $_ => 'float' } qw(
        flood_protection max_rate rate
    ) ),
    ( map { $_ => 'date'  } qw(
        started date mac_changed state_changed last_queried
        next_sweep
    ) ),
);

my %TYPE_CONVERSION_MAP = (
    state => {
        fmt => '%s',
    },
    arp_update_flags => {
        convert => sub { join(',', update_flags_to_string($_[0])) },
        save_raw => 'raw_%s',
        convert_raw => sub { ($_[0] // 0) + 0 },
        fmt => '%s',
    },
    log_level => {
        convert => \&log_level_to_string,
        save_raw => 'raw_%s',
        convert_raw => sub { ($_[0] // 0) + 0 },
        fmt => '%s',
    },
    log_mask => {
        convert => sub { join(',', event_mask_to_string($_[0])) },
        save_raw => 'raw_%s',
        convert_raw => sub { ($_[0] // 0) + 0 },
        fmt => '%s',
    },
    boolean => {
        convert => \&int2bool,
        save_raw => 'raw_%s',
        convert_raw => sub { ($_[0] // 0) + 0 },
        fmt => '%s',
    },
    int => {
        convert => sub { $_[0] + 0 },
        fmt => '%d',
    },
    float => {
        convert => sub { $_[0] + 0 },
        fmt => '%0.2f',
    },
    ip => {
        convert  => \&hex2ip,
        save_raw => 'hex_%s',
        fmt => '%s',
    },
    mac => {
        convert => \&hex2mac,
        save_raw => 'hex_%s',
        fmt => '%s',
    },
    date => {
        convert  => \&format_time,
        fmt      => '%s',
        save_raw => 'tm_%s',
        convert_raw => sub { ($_[0] // 0) + 0 },
    },
);

my %VALID_OUTPUT_FORMAT = (
    map { $_ => $_ } qw( json yaml native raw )
);

# Values set on the Command Line.
has debug         => ( is => 'rw', isa => Maybe[Bool], default => \&FALSE );
has output_format => (
    is => 'rw',
    isa => Str,
    default => sub { 'native' }
);
has quiet         => ( is => 'rw', isa => Maybe[Bool], default => \&FALSE );
has socket        => (
    is       => 'rw',
    required => 1,
    isa      => Str,
    default  => sub { 0 }
);
has test        => ( is => 'rw', isa => Maybe[Bool], default => \&FALSE );
has verbose     => ( is => 'rw', isa => Int, default => sub { 0 } );

#########################################################################
has interactive => (
    is      => 'rw',
    isa     => Bool,
    default => sub { -t STDOUT && -t STDIN },
);

has command_doc => (
    is       => 'rwp',
    isa      => HashRef,
    init_arg => undef,
    default  => sub { {} },
);

has conn => (
    is       => 'rwp',
    isa      => InstanceOf['M6::ArpSponge::Control::Client'],
    init_arg => undef,
);

has status => (
    is => 'rwp',
    isa => HashRef,
    default => sub { { pid => -1 } },
);

has term => (
    is       => 'rwp',
    isa      => InstanceOf['Term::CLI'],
    init_arg => undef,
);

has json => (
    is  => 'ro',
    isa => Object,
    builder => sub {
        JSON::MaybeXS->new(
            convert_blessed => 1,
            pretty          => 1,
        );
    },
);

has yaml => (
    is  => 'ro',
    isa => InstanceOf['YAML::PP'],
    builder => sub {
        YAML::PP->new(
            yaml_version      => [qw( 1.2 1.1 )],
            schema            => ['+'],
            boolean           => 'boolean',
            cyclic_refs       => 'fatal',
            duplicate_keys    => 0,
            indent            => 2,
            width             => 78,
            header            => 1,
            footer            => 0,
            version_directive => 1,
        );
    }
);

has network => (
    is      => 'rwp',
    isa     => InstanceOf['NetAddr::IP'],
    default => sub {
        NetAddr::IP->new('127.0.0.0/24');
    }
);

my $APP;

my $COMMAND_DOC;    # Filled in further down.
my $CONN;

sub DEMOLISH {
    my ($self, $in_global_destruction) = @_;
    $self->conn->close if $self->conn;
}

sub new_from_cli {
    my ($class, %arg) = @_;

    my $settings = M6::ArpSponge::Asctl::App::Settings->new();

    $settings->parse_command_line(%arg);
    if ($settings->error) {
        die $settings->prog_name, ": ", $settings->error,
            "\n", $settings->usage_msg;
    }

    return $class->new($settings->hash->%*);
}

sub setup {
    my ($self) = @_;

    my $command_doc = $self->mk_command_doc($COMMAND_DOC);
    $self->_set_command_doc($command_doc);

    my $sockname = $self->socket;
    if (!$self->test) {
        $self->printv("connecting to arpsponge on $sockname\n");
        my $sock = M6::ArpSponge::Control::Client->new(fname => $sockname);
        my $status_info = $sock->open_connection
            or die "$sockname: ".$sock->error."\n";
        my $net = hex2ip($status_info->{network}).'/'.$status_info->{prefixlen};
        $self->_set_status($status_info);
        $self->_set_network(NetAddr::IP->new($net));
        $self->_set_conn($sock);
    }
    else {
        $self->printv("test mode: not connecting to arpsponge on $sockname\n");
    }

    $self->setup_term_cli();
}

sub run {
    my ($self, %arg) = @_;

    my $args = $arg{args} // [];

    $self->verbose($self->verbose + $self->interactive);

    my $term = $self->term;
    if ($args->@*) {
        $self->interactive(FALSE);
        $term->execute_line(join(' ', $args->@*));
    }
    else {
        while (defined (my $line = $term->readline)) {
            $term->execute_line($line);
        }
        print "\n";
    }
    $self->execute_exit(0);
}

sub print_error_cond {
    my ($self, $cond, @args) = @_;
    my $out = join('', @args);
    chomp($out);
    if ($cond) {
        say STDERR $out;
        $self->term->term->on_new_line() if $self->term;
    }
    return;
}

sub print_error {
    my ($self, @args) = @_;
    return $self->print_error_cond(1, @args);
}

sub printv {
    my ($self, @args) = @_;
    return if !$self->verbose;

    my $line = join('', @args);
    print STDOUT $line;
    if ($self->term && $line =~ /\n$/ && -t STDOUT) {
        $self->term->term->on_new_line();
    }
}

sub DEBUG {
    my ($self, @args) = @_;
    $self->print_error(@args) if $self->debug;
}

# $cmd = $app->make_command( name => NAME, ... );
# $cmd = make_command( data_key => KEY, name => NAME, ... );
#
#   Convenience wrapper to make a Term::CLI::Command reference
#   with the given parameters.
#
#   It tries to auto-determine usage, summary, description,
#   and callback arguments for the constructor.
#
#   The "data_key" (which defaults to the value of "name" if
#   not given) is used to look up documentation sections
#   in the command_doc hash. The "$data_key:usage",
#   "$data_key:summary", and "$data_key:description" are used
#   for the usage, summary, and description arguments to the
#   object constructor.
#
#   If no explicit "callback" argument is given, we try to see
#   if "callback_${data_key}" exists as a method and, if so,
#   use that as the "callback" argument.
#
sub make_command {
    my ($self, %arg) = @_;

    my $data_key = $arg{data_key} // $arg{name};
    delete $arg{data_key};

    my $command_doc = $self->command_doc;
    my $usage       = $command_doc->{"$data_key:usage"};
    my $summary     = $command_doc->{"$data_key:summary"};
    my $description = $command_doc->{"$data_key:description"};

    my $callback = $arg{callback};
    if (!exists $arg{callback}) {
        my $method_name = "callback_${data_key}";
        my $method_ref  = $self->can($method_name);
        if ($method_ref) {
            $callback = sub { $self->$method_ref(@_) };
        }
        else {
            warn "$arg{name}/$data_key => $method_name = undef\n";
        }
    }

    return Term::CLI::Command->new(
        ( defined $usage       ? (usage       => $usage)       : () ),
        ( defined $summary     ? (summary     => $summary)     : () ),
        ( defined $description ? (description => $description) : () ),
        ( defined $callback    ? (callback    => $callback)    : () ),
        %arg
    );
}


#############################################################################

# $self->setup_term_cli();
#
#   Initialiase the object's Term::CLI object and add all the CLI
#   command definitions to it.
#
sub setup_term_cli {
    my ($self) = @_;

    if ($self->interactive) {
        $SIG{INT} = 'IGNORE';
    }

    my $term = Term::CLI->new(
        name     => 'asctl',
        prompt   => 'asctl> ',
        skip     => qr{^ \s* (?:\#.*)? $}x,
        callback => sub {
            my ($cmd, %args) = @_;
            say "ERROR: $args{error}." if $args{status} < 0;
        }
    );
    $self->_set_term($term);

    my $ip_network = sub { $self->network };

    # command: exit
    # command: quit (alias for exit)
    # command: ping
    $term->add_command(
        $self->make_command( name => 'exit' ),
        $self->make_command( name => 'quit' ),
        $self->make_command(
            name    => 'ping',
            options => [ 'count|c=i', 'delay|d=f' ],
        ),
    );

    #
    # command: clear
    #
    $term->add_command($self->make_command(
        name => 'clear',
        callback => undef,
        commands => [
            $self->make_command(
                data_key  => 'clear_ip',
                name      => 'ip',
                arguments => [
                    M6::ArpSponge::Asctl::Arg::IP_Filter->new(
                        name => 'IP',
                        max_occur => 0,
                        network_prefix => $ip_network,
                    ),
                ],
            ),
            $self->make_command(
                data_key    => 'clear_arp',
                name        => 'arp',
                arguments   => [
                    M6::ArpSponge::Asctl::Arg::IP_Filter->new(
                        name => 'IP',
                        max_occur => 0,
                        network_prefix => $ip_network,
                    ),
                ],
            ),
        ],
    ));

    #
    # command: load status
    #
    $term->add_command($self->make_command(
        name     => 'load',
        data_key => 'load_status',
        callback => undef,
        commands => [
            $self->make_command(
                name        => 'status',
                data_key    => 'load_status',
                arguments   => [
                    Term::CLI::Argument::Filename->new(
                        name  => 'file',
                        occur => 1,
                    ),
                ],
            ),
        ],
    ));

    #
    # command: dump status
    #
    $term->add_command($self->make_command(
        name        => 'dump',
        data_key    => 'dump_status',
        callback    => undef,
        commands    => [
            $self->make_command(
                name        => 'status',
                data_key    => 'dump_status',
                arguments   => [
                    Term::CLI::Argument::Filename->new(
                        name      => 'file',
                        min_occur => 0,
                    ),
                ],
            ),
        ],
    ));

    #
    # command: probe
    #
    $term->add_command($self->make_command(
        name      => 'probe',
        options   => [ 'delay|d=f', 'count|c=i' ],
        arguments => [
            M6::ArpSponge::Asctl::Arg::IP_Filter->new(
                name           => 'IP',
                max_occur      => 0,
                network_prefix => $ip_network,
            ),
        ],
    ));

    #
    # command: show
    #
    $term->add_command($self->make_command(
        name        => 'show',
        callback    => undef,
        options     => [ 'format=s', 'json|j', 'raw|r', 'yaml|y' ],
        commands    => [
            # show arp
            $self->make_command(
                name        => 'arp',
                data_key    => 'show_arp',
                arguments   => [
                    M6::ArpSponge::Asctl::Arg::IP_Filter->new(
                        name           => 'IP',
                        occur          => 0,
                        network_prefix => $ip_network,
                    ),
                ],
            ),

            # show ip
            $self->make_command(
                name      => 'ip',
                data_key  => 'show_ip',
                arguments => [
                    M6::ArpSponge::Asctl::Arg::IP_Filter->new(
                        name           => 'IP',
                        occur          => 0,
                        network_prefix => $ip_network,
                    ),
                ],
            ),

            # show log
            $self->make_command(
                name      => 'log',
                data_key  => 'show_log',
                arguments => [
                    Term::CLI::Argument::Number::Int->new(
                        name      => 'nlines',
                        min_occur => 0,
                        min       => 1,
                    ),
                ],
            ),

            # show parameters
            $self->make_command(
                name        => 'parameters',
                data_key    => 'show_parameters',
            ),

            # show version
            $self->make_command(
                name        => 'version',
                data_key    => 'show_version',
            ),

            # show status
            $self->make_command(
                name => 'status',
                data_key => 'show_status',
            ),

            # show uptime
            $self->make_command(
                name => 'uptime',
                data_key => 'show_uptime',
            ),
        ]
    ));

    #
    # command: sponge & unsponge
    #
    $term->add_command(
        $self->make_command(
            name        => 'sponge',
            arguments   => [
                M6::ArpSponge::Asctl::Arg::IP_Filter->new(
                    name => 'IP',
                    max_occur => 0,
                    network_prefix => $ip_network,
                ),
            ],
        ),
        $self->make_command(
            name        => 'unsponge',
            arguments   => [
                M6::ArpSponge::Asctl::Arg::IP_Filter->new(
                    name           => 'IP',
                    max_occur      => 0,
                    network_prefix => $ip_network,
                ),
            ],
        ),
    );

    #
    # command: inform X about Y
    #
    $term->add_command($self->make_command(
        name        => 'inform',
        options     => [ 'delay|d=f' ],
        arguments   => [
            M6::ArpSponge::Asctl::Arg::IP_Filter->new(
                name           => 'dst_list',
                occur          => 1,
                network_prefix => $ip_network,
            ),
        ],
        commands    => [
            $self->make_command(
                name        => 'about',
                data_key    => 'inform',
                callback    => undef,
                arguments   => [
                    M6::ArpSponge::Asctl::Arg::IP_Filter->new(
                        name => 'src_list',
                        occur => 1,
                        network_prefix => $ip_network,
                    ),
                ],
            )
        ]
    ));

    #
    # command: set
    #
    my $set_command = $self->make_command(
        name        => 'set',
        data_key    => 'set',
        callback    => undef,
    );
    $term->add_command($set_command);

    # set arp_update_flags
    $set_command->add_command($self->make_command(
        name        => 'arp_update_flags',
        data_key    => 'set_arp_update_flags',
        arguments   => [
            M6::ArpSponge::Asctl::Arg::Arp_Update_Flags->new(
                name           => 'flags',
                max_occur      => -1,
            ),
        ],
    ));

    # set flood_protection
    $set_command->add_command($self->make_command(
        name        => 'flood_protection',
        data_key    => 'set_flood_protection',
        arguments => [
            Term::CLI::Argument::Number::Float->new(
                name      => 'rate',
                min       => 0,
                inclusive => 0,
            ),
        ],
    ));

    # set ip
    $set_command->add_command($self->make_command(
        name      => 'ip',
        data_key  => 'set_ip',
        callback  => undef,
        arguments => [
            M6::ArpSponge::Asctl::Arg::IP_Filter->new(
                name           => 'IP',
                occur          => 1,
                network_prefix => $ip_network,
            ),
        ],
        commands => [
            $self->make_command(
                name      => 'alive',
                data_key  => 'set_ip_alive',
                arguments => [
                    M6::ArpSponge::Asctl::Arg::MAC_Address->new(
                        name      => 'mac',
                        min_occur => 0,
                        max_occur => 1,
                    ),
                ],
            ),
            $self->make_command(
                name     => 'dead',
                data_key => 'set_ip_dead',
            ),
            $self->make_command(
                name      => 'pending',
                data_key  => 'set_ip_pending',
                arguments => [
                    Term::CLI::Argument::Number::Int->new(
                        name      => 'state',
                        min_occur => 0,
                        max_occur => 1,
                        min       => 0,
                    ),
                ],
            ),
            $self->make_command(
                name     => 'mac',
                data_key => 'set_ip_mac',
                arguments => [
                    M6::ArpSponge::Asctl::Arg::MAC_Address->new(
                        name      => 'mac',
                        min_occur => 0,
                        max_occur => 1,
                    ),
                ],
            ),
        ],
    ));

    # set log_mask
    $set_command->add_command($self->make_command(
        name        => 'log_mask',
        data_key    => 'set_log_mask',
        arguments   => [
            M6::ArpSponge::Asctl::Arg::Log_Event_Mask->new(
                name           => 'mask',
                max_occur      => -1,
            ),
        ],
    ));

    # set log_level
    $set_command->add_command($self->make_command(
        name        => 'log_level',
        data_key    => 'set_log_level',
        arguments   => [
            M6::ArpSponge::Asctl::Arg::Log_Level->new(
                name           => 'level',
            ),
        ],
    ));

    # set max_pending
    $set_command->add_command($self->make_command(
        name        => 'max_pending',
        data_key    => 'set_max_pending',
        arguments   => [
            Term::CLI::Argument::Number::Int->new(
                name      => 'nprobes',
                min       => 1,
            ),
        ],
    ));

    # set max_rate
    $set_command->add_command($self->make_command(
        name        => 'max_rate',
        data_key    => 'set_max_rate',
        arguments => [
            Term::CLI::Argument::Number::Float->new(
                name      => 'rate',
                min       => 0,
            ),
        ],
    ));

    # set passive_mode
    $set_command->add_command($self->make_command(
        name        => 'passive_mode',
        data_key    => 'set_passive_mode',
        arguments => [
            Term::CLI::Argument::Bool->new(
                name         => 'bool',
                true_values  => ['on',  'yes', 'true' ],
                false_values => ['off', 'no',  'false'],
            ),
        ],
    ));

    # set proberate
    $set_command->add_command($self->make_command(
        name        => 'proberate',
        data_key    => 'set_proberate',
        arguments => [
            Term::CLI::Argument::Number::Float->new(
                name      => 'rate',
                min       => 0,
                inclusive => 0,
            ),
        ],
    ));

    # set queuedepth
    $set_command->add_command($self->make_command(
        name        => 'queuedepth',
        data_key    => 'set_queuedepth',
        arguments => [
            Term::CLI::Argument::Number::Int->new(
                name      => 'depth',
                min       => 1,
            ),
        ],
    ));


    #
    # command: help
    #
    $term->add_command( Term::CLI::Command::Help->new() );

    $term->term->Attribs->{sort_completion_matches} = 0;

    return $term;
}


##############################################################################
# Command callbacks.
##############################################################################

sub callback_noop {
    my ($self, $cmd, %args) = @_;
    return %args if $args{status} < 0;
    my @cmd_path = $args{command_path}->@*;
    my $app = (shift @cmd_path)->name;
    my $cmd_name = join(' ', map { $_->name } @cmd_path);
    say "($app:", $cmd->name, ") [FIXME] [NOOP] $cmd_name",
            map { " <$_>" } $args{arguments}->@*;
    return %args;
}

*callback_quit = \&callback_exit;
sub callback_exit {
    my ($self, $cmd, %args) = @_;
    return %args if $args{status} < 0;
    $self->execute_exit(0);
}

sub execute_exit {
    my ($self, $exit_code) = @_;
    if ($self->conn) {
        $self->conn->send_command(action => 'quit');
    }
    exit $exit_code;
}

sub callback_ping {
    my ($self, $cmd, %args) = @_;
    return %args if $args{status} < 0;

    my $opt = $args{options};

    my $count = validate_int(
        $opt->{count} // 1,
        name  => 'option count',
        error => \$args{error},
        min   => 1
    );
    defined $count or return (%args, status => -1);

    my $delay = validate_float(
        $opt->{delay} // 1,
        name  => 'option delay',
        error => \$args{error},
        min   => 0.01
    );
    defined $delay or return (%args, status => -1);

    my @rtt;
    my ($min_rtt, $max_rtt, $tot_rtt) = (undef, undef, 0);
    my $interrupt = 0;
    local ($::SIG{INT}) = sub { $interrupt++ };
    my ($ns, $nr) = (0, 0);
    my $global_start = time;
    for my $n (0..$count-1) {
        my $start = time;
        $ns++;
        my $reply = $self->check_send_command('ping');
        last if !defined $reply;

        my $rtt   = (time - $start)*1000;
        $tot_rtt += $rtt;
        if (!defined $min_rtt) {
            $min_rtt = $max_rtt = $rtt;
        }
        else {
            $min_rtt = $rtt if $rtt < $min_rtt;
            $max_rtt = $rtt if $rtt > $max_rtt;
        }
        push @rtt, $rtt;
        $nr++;
        $self->print_output([
            "reply from #%d: time=%0.3f ms\n", $reply->{pid}, $rtt
        ]);

        sleep($delay) if $n < $count - 1;
        if ($interrupt) {
            $self->print_error("** Interrupt");
            last;
        }
    }
    if ($count>1) {
        my $loss = ($ns - $nr) / ($ns ? $ns : 1) * 100;
           $loss = floor($loss+0.5);
        my $time = (time - $global_start)*1000;
           $time = floor($time+0.5);
        my $avg_rtt = $tot_rtt / ($nr ? $nr : 1);
        my $mdev_rtt = 0;
        for my $x (@rtt) { $mdev_rtt += abs($avg_rtt - $x) }
        $mdev_rtt = $mdev_rtt / ($nr ? $nr : 1);
        $self->print_output(
            [ "--- %s ping statistics ---\n", $self->status->{id}   ],
            [ "%d packets transmitted, %d received, ", $ns, $nr     ],
            [ "%d%% packet loss, time %dms\n", $loss, $time         ],
            [ "rtt min/avg/max/mdev = %0.3f/%0.3f/%0.3f/%0.3f ms\n",
                $min_rtt, $avg_rtt, $max_rtt, $mdev_rtt ]
        );
    }
    return %args;
}

sub callback_clear_ip {
    my ($self, $cmd, %args) = @_;

    return %args if $args{status} < 0;

    my @cmd_path = $args{command_path}->@*;

    my $app = (shift @cmd_path)->name;

    my $cmd_name = join(' ', map { $_->name } @cmd_path);

    say "[FIXME] $cmd_name";

    say dump($args{arguments});

    return %args;
}

sub callback_clear_arp {
    my ($self, @args) = @_;
    return $self->callback_noop(@args);
}

sub callback_load_status {
    my ($self, @args) = @_;
    return $self->callback_noop(@args);
}

sub callback_dump_status {
    my ($self, @args) = @_;
    return $self->callback_noop(@args);
}

sub callback_probe {
    my ($self, $cmd, %args) = @_;
    return %args if $args{status} < 0;

    my $opt = $args{options};

    my $count = validate_int(
        $opt->{count} // 1,
        name  => 'option count',
        error => \$args{error},
        min   => 1
    );
    defined $count or return (%args, status => -1);

    my $delay = validate_float(
        $opt->{delay} // 1,
        name  => 'option delay',
        error => \$args{error},
        min   => 0.01
    );
    defined $delay or return (%args, status => -1);

    say "probe count=$count delay=$delay";

    say dump($args{arguments});
    return %args;
}

sub callback_show_arp {
    my ($self, @args) = @_;
    return $self->callback_noop(@args);
}

sub expand_ip_range {
    my ($self, $range) = @_;
    my @list;

    for my $chunk ($range->@*) {
        for my $i ($chunk->{ip_int_lo} .. $chunk->{ip_int_hi}) {
            push @list, unpack("H8", pack("N", $i));
        }
    }
    return @list;
}

sub get_ip_info {
    my ($self, @args) = @_;

    my @ip_list;
    my %state_filter;
    for my $arg (@args) {
        if (ref $arg) {
            push @ip_list, $self->expand_ip_range($arg);
        }
        else {
            my $err = '';
            if (uc $arg eq 'ALL') {
                $state_filter{PENDING(0)} = $state_filter{STATIC}
                    = $state_filter{DEAD} = $state_filter{ALIVE}
                    = 1;
                next;
            }

            if (my $state = is_valid_state($arg, -err => \$err)) {
                $state_filter{$state} = 1;
            }
            else {
                return $self->set_error("invalid state '%s'", $arg);
            }
        }
    }

    my $reply = $self->check_send_command(
        'get_ip',
        ip => \@ip_list,
    ) or return;

    my $want_pending = $state_filter{PENDING(0)};
    if (keys %state_filter && !$state_filter{ALL}) {
        $reply = [ grep {
            $state_filter{$_->{state}}
            || ($want_pending && $_->{state} >= PENDING(0))
        } $reply->@* ];
    }
    return $reply;
}


sub callback_show_ip {
    my ($self, $cmd, %args) = @_;

    return %args if !$self->_check_cli_status(\%args);

    my $ip_args = $args{arguments};
    my $reply = $self->get_ip_info($ip_args->@*);

    $self->print_output($self->json->encode($reply));
    return (%args, status => 1);
}


sub callback_show_log {
    my ($self, @args) = @_;
    return $self->callback_noop(@args);
}

sub callback_show_parameters {
    my ($self, @args) = @_;
    return $self->callback_noop(@args);
}

#############################################################################
sub callback_show_status {
    my ($self, $cmd, %args) = @_;

    return %args if $args{status} < 0;

    my $opts = $args{options};
    $opts->{format} = $self->validate_output_format($opts)
        or return (%args, status => 1);

    my $reply = $self->get_status_info($opts);
    return (%args, status => 1) if !defined $reply;

    if ($opts->{format} eq 'raw') {
        $self->print_output($self->json->encode($reply));
        return %args;
    }

    my %raw_data;
    @raw_data{qw(
        interface id ip pid prefixlen version
        tm_date tm_started
        hex_network
        hex_ip hex_mac tm_next_sweep
    )} = $reply->@{qw(
        interface id ip pid prefixlen version
        date started
        network
        ip mac next_sweep
    )};

    my %data = (
        %raw_data,
        date        => format_time($raw_data{tm_date}),
        started     => format_time($raw_data{tm_started}),
        network     => hex2ip($raw_data{hex_network}),
        ip          => hex2ip($raw_data{hex_ip}),
        mac         => hex2mac($raw_data{hex_mac}),
        next_sweep  => format_time($raw_data{tm_next_sweep}),
    );

    if ($opts->{format} ne 'native') {
        delete @data{grep { /^(?:hex|raw)_/ } keys %data};
        delete @data{grep { /^tm_/ } keys %data} if !$opts->{extended};

        my $ret_data = { 'arpsponge.status' => \%data };
        $self->print_output(
            $opts->{format} eq 'json'
                ? $self->json->encode($ret_data)
                : $self->yaml->dump_string($ret_data)
        );
        return %args;
    }

    # Produce native output.
    my $tf = '%-'.$self->_find_longest_hash_key(\%data).'s';

    $self->print_output(
        [ "$tf%s\n",      'id:',        $data{id}       // '?'       ],
        [ "$tf%d\n",      'pid:',       $data{pid}      // '?'       ],
        [ "$tf%s\n",      'version:',   $data{version}  // '?'       ],
        [ "$tf%s [%d]\n", 'date:',
            $data{date} // '?', $data{tm_date} // '?'                ],
        [ "$tf%s [%d]\n", 'started:',
            $data{started}, $data{tm_started}                        ],
        [ "$tf%s/%d\n",   'network:',
            $data{network} // '?', $data{prefixlen} // '?'           ],
        [ "$tf%s\n",      'interface:', $data{interface} // '?'      ],
        [ "$tf%s\n",      'IP:',        $data{ip}        // '(none)' ],
        [ "$tf%s\n",      'MAC:',       $data{mac}       // '(none)' ],
        [ "$tf%s",        'next sweep:', $data{next_sweep}           ],
            ($data{tm_next_sweep} ?
                sprintf(" (in %d secs) [%d]",
                    $data{tm_next_sweep}-$data{tm_date},
                    $data{tm_next_sweep})
                : ''
            ),
            "\n",
    );
    return %args;
}

sub _find_longest_hash_key {
    my ($self, $hash) = @_;
    return max map { length($_) } keys $hash->%*;
}

# Check that the callback status is >= 0,
# check the output format option (setting default if necessary),
# and check whether we have a connection.
# Return 1 if this is all true.
# Otherwise, set the status to -1 and return false.
sub _check_cli_status {
    my ($self, $args) = @_;

    return if $args->{status} < 0;

    my $opts = $args->{options};
    $opts->{format} = $self->validate_output_format($opts);
    if (!$opts->{format}) {
        $args->{status} = -1;
        return;
    }

    if (!$self->conn) {
        $self->print_error("no connection to daemon");
        $args->{status} = -1;
        return;
    }
    return 1;
}




# $reply = get_status_info($conn, \%opts);
#
#   Helper function for status.
#
sub get_status_info {
    my ($self, $opts) = @_;

    my $reply;

    my $conn = $self->conn;

    if ($conn) {
        $reply = $self->check_send_command('get_status') or return;
    }
    else {
        $reply = {
            id        => 'arpsponge-test',
            version   => '0.0',
            pid       => 0,
            network   => ip2hex('198.51.100.0'),
            prefixlen => 24
        };
    }

    $self->_set_status($reply);
    return $reply;
}

sub callback_show_uptime {
    my ($self, @args) = @_;
    return $self->callback_noop(@args);
}

sub callback_show_version {
    my ($self, @args) = @_;
    return $self->callback_noop(@args);
}

sub callback_sponge {
    my ($self, @args) = @_;
    return $self->callback_noop(@args);
}

sub callback_unsponge {
    my ($self, @args) = @_;
    return $self->callback_noop(@args);
}

sub callback_inform {
    my ($self, @args) = @_;
    return $self->callback_noop(@args);
}

sub callback_set_arp_update_flags {
    my ($self, $cmd, %args) = @_;
    return %args if $args{status} < 0;

    my @cmd_path = $args{command_path}->@*;
    my $app = (shift @cmd_path)->name;
    my $cmd_name = join(' ', map { $_->name } @cmd_path);

    my @txt_args = $args{arguments}->@*;
    say "($app) $cmd_name", map { " <$_>" } @txt_args;

    my $flags_arg =
            M6::ArpSponge::Asctl::Arg::Arp_Update_Flags->new(
                name           => 'flags',
                max_occur      => -1,
            );

    my $flags = $flags_arg->translate(join(',', @txt_args), \%args);
    say "[FIXME] ($app) $cmd_name -> $flags";
    return %args;
}

sub callback_set_flood_protection {
    my ($self, @args) = @_;
    return $self->callback_noop(@args);
}

sub callback_set_ip_alive {
    my ($self, @args) = @_;
    return $self->callback_noop(@args);
}

sub callback_set_ip_dead {
    my ($self, @args) = @_;
    return $self->callback_noop(@args);
}

sub callback_set_ip_pending {
    my ($self, @args) = @_;
    return $self->callback_noop(@args);
}

sub callback_set_ip_mac {
    my ($self, $cmd, %args) = @_;
    return %args if $args{status} < 0;

    my @cmd_path = $args{command_path}->@*;
    my $app = (shift @cmd_path)->name;
    my $cmd_name = join(' ', map { $_->name } @cmd_path);

    my @txt_args = $args{arguments}->@*;
    say "($app) $cmd_name", map { " <$_>" } @txt_args;

    say dump(@txt_args);

    return %args;
}


sub callback_set_log_mask {
    my ($self, $cmd, %args) = @_;
    return %args if $args{status} < 0;

    my @cmd_path = $args{command_path}->@*;
    my $app = (shift @cmd_path)->name;
    my $cmd_name = join(' ', map { $_->name } @cmd_path);

    my @txt_args = $args{arguments}->@*;
    say "($app) $cmd_name", map { " <$_>" } @txt_args;

    my $mask_arg =
            M6::ArpSponge::Asctl::Arg::Log_Event_Mask->new(
                name           => 'mask',
                max_occur      => -1,
            );

    my $mask = $mask_arg->translate(join(',', @txt_args), \%args);
    say "[FIXME] ($app) $cmd_name -> $mask";
    return %args;
}


sub callback_set_log_level {
    my ($self, $cmd, %args) = @_;
    return %args if $args{status} < 0;

    my @cmd_path = $args{command_path}->@*;
    my $app = (shift @cmd_path)->name;
    my $cmd_name = join(' ', map { $_->name } @cmd_path);

    my @txt_args = $args{arguments}->@*;
    say "($app) $cmd_name", map { " <$_>" } @txt_args;

    my $level_arg =
            M6::ArpSponge::Asctl::Arg::Log_Level->new(
                name           => 'level',
                max_occur      => -1,
            );

    my $level = $level_arg->translate(join(',', @txt_args), \%args);
    say "[FIXME] ($app) $cmd_name -> $level";
    return %args;
}


sub callback_set_max_pending {
    my ($self, @args) = @_;
    return $self->callback_noop(@args);
}

sub callback_set_max_rate {
    my ($self, @args) = @_;
    return $self->callback_noop(@args);
}

sub callback_set_passive_mode {
    my ($self, @args) = @_;
    return $self->callback_noop(@args);
}

sub callback_set_proberate {
    my ($self, @args) = @_;
    return $self->callback_noop(@args);
}

sub callback_set_queuedepth {
    my ($self, @args) = @_;
    return $self->callback_noop(@args);
}

#############################################################################
# Server communication
##############################################################################
sub check_send_command {
    my ($self, $command, %arg) = @_;

    my $conn = $self->conn // return;

    my $reply = $conn->send_command(
        action     => $command,
        parameters => \%arg
    ) or return;

    if (!$reply->{success}) {
        my $err = $reply->{error} //= 'unknown error';
        return $self->print_error($err);
    }

    return $reply->{result};
}

# ($opts, $reply, $records, $tag_fmt)
#       = $app->parse_server_reply($reply, \%opts, [, $key]);
#
#   Helper function for parsing replies from server.
#
#   Parameters:
#
#       $reply    - Raw reply from server.
#       $key      - Key to store records under. If not given, records will be
#                   stored in an array.
#
#   Returns:
#
#       $opts     - The input $opts hash, but with default values filled in.
#       $reply    - The server reply (possibly with IP/MAC addresses
#                   translated).
#       $output   - A reference to an array of output records. Each
#                   record is a hash (ref) containing key=>value pairs.
#       $tag_fmt  - Printf format string for the largest "key" string,
#                   e.g. "%-20s".
#
sub parse_server_reply {
    my ($self, $reply, $opts) = @_;

    return if !defined $reply;

    # FIXME
    # Since we communicate in JSON objects, this is not required anymore,
    # except maybe to find the correct "taglen".
    return;

    #$opts //= {};

    #my @output;
    #my %info = $reply->result->%*;

    #my $taglen = max map { length($_) } keys %info;

    #for my $record (split(/\n\n/, $reply)) {
    #    my %info;
    #    for my $line (split("\n", $record)) {
    #        $line =~ /(?<k>.*?)=(?<v>.*)$/ or next;
    #        my ($k, $v) = @+{qw( k v )};
    #        if (my $type = $ATTR_TYPE{$k}) {
    #            if (my $cv = $TYPE_CONVERSION_MAP{$type}) {
    #                if ($cv->{convert}) {
    #                    if (my $save_k = $cv->{save_raw}) {
    #                        $v = $cv->{convert_raw}->($v) if $cv->{convert_raw};
    #                        $info{sprintf($save_k, $k)} = $v;
    #                    }
    #                    $v = $cv->{convert}->($v);
    #                }
    #            }
    #        }
    #        $taglen = length($k) if length($k) > $taglen;
    #        $info{$k} = $v;
    #    }

    #    push @output, \%info;
    #}

    #$taglen++;
    #return ($opts, $reply, \@output, "%-${taglen}s ");
}

##############################################################################
# Output generation
##############################################################################

# $obj->print_output($msg, ...);
#
#   Print output, through the Term::CLI pager.
#   If any $msg argument is an ARRAY REF, it will be
#   passed to sprintf().
#
sub print_output {
    my ($self, @args) = @_;
    # Cannot use "sprintf($_->@*)" as that will result in a string
    # containing the number of elements of $_->@*. :-(
    my $output = join('',
        map {
            ref $_ ? sprintf($_->[0], $_->@[1..$#$_]) : $_
        } @args
    );
    $output .= "\n" if length($output) && substr($output, -1) ne "\n";

    if (!$self->interactive) {
        return print $output;
    }

    my %result = $self->term->write_pager(text => $output);
    if ($result{status} != 0) {
        my $err = $result{error} // 'unknown error';
        say STDERR "Error printing output: $err";
        return;
    }
    return 1;
}

##############################################################################
# Argument validation
##############################################################################

sub validate_num {
    my ($value, %args) = @_;

    my ($name, $type, $min, $max, $inclusive)
        = @args{qw( name type min max inclusive )};

    my $err = delete $args{error};

    my $class = qq{Term::CLI::Argument::Number::$type};

    my $obj = $class->new(
        name => $name,
        (defined $min ? (min => $min) : ()),
        (defined $max ? (max => $max) : ()),
        (defined $inclusive ? (inclusive => $inclusive) : ()),
    );

    my $validated = $obj->validate($value);
    return $validated if defined $validated;

    if (ref $err) {
        $$err = qq{Value "$value" invalid for $name (}.$obj->error().')';
    }
    return;
}

sub validate_int {
    my ($value, %args) = @_;
    return validate_num($value, %args, type => 'Int');
}

sub validate_float {
    my ($value, %args) = @_;
    return validate_num($value, %args, type => 'Float');
}

sub validate_output_format {
    my ($self, $opts) = @_;

    my $fmt = $opts->{format};
    if ($fmt) {
        if (my $val = $VALID_OUTPUT_FORMAT{lc $fmt}) {
            return $val;
        }
        my @formats = sort keys %VALID_OUTPUT_FORMAT;
        my $last_fmt = pop @formats;

        my $fmt_list = join('', map { "'$_', " } @formats);
        $fmt_list .= "or " if length($fmt_list);
        $fmt_list .= $last_fmt;

        return $self->print_error("invalid format '$fmt'; need $fmt_list");
    }

    for my $k (sort keys %VALID_OUTPUT_FORMAT) {
        return $VALID_OUTPUT_FORMAT{$k} if $opts->{$k};
    }
    return $self->output_format;
}

#############################################################################
# $command_doc = mk_command_doc($doc_text);
#
#   Get documentation information from the $doc_text string.
#   The $doc_text string is divided in "chapters" using '@@' markers,
#   and each chapter has named "sections".
#
#       @@ >> clear
#       = summary
#       clear IP state and ARP entries
#       = description
#       Clear IP state and ARP entries from their respective tables.
#
#   Parse these sections and return a reference to the hash that
#   stores them.
#
sub mk_command_doc {
    my ($self, $doc_text) = @_;

    my %command_doc;
    $doc_text =~ s{ ^ \@\@ \h+ \# .* $ }{}gmx; # remove comment lines.

    # Every command chapter starts with line '@@ >> name\n' end continues
    # until the next '@@ >> ...' line.
    #
    # Each chapter contains sections that start with '= name'.
    #
    while ($doc_text =~
        m{
            ^ \@\@ \h+ >> \h+ (?<chapter_name> \S+) \h* $
                (?<chapter_text> .*?)
            (?= ^\@\@)
        }gmsx
    ) {
        my $chapter_name = $+{chapter_name};
        my $chapter_text = $+{chapter_text};

        while ($chapter_text =~
            m{
                ^ = \h+ (?<section_name> \S+) \h* \n
                    (?<section_text> .*?)
                (?= \Z | (^=\h+\S) )
            }gmsx
        ) {
            my $section_name = $+{section_name};
            chomp(my $section_text = $+{section_text});
            if ($section_name eq 'usage') {
                $section_text .= "\nX<$chapter_name>";
            }
            $command_doc{"$chapter_name:$section_name"} = $section_text;
        }
    }
    return \%command_doc;
}


$COMMAND_DOC =<<'@@ END';
@@ ######################################################################
@@ # Command documentation, see mk_command_doc()
@@ ######################################################################

@@ ######################################################################
@@ >> clear
= summary
clear IP state and ARP entries
= description
Clear IP state and ARP entries from their respective tables. See the
sub-commands for more information.

@@ >> clear_arp
= summary
clear ARP table for given IP address(es)
= description
Clear the arpsponge's ARP table for the given IP address(es).
Each I<IP> argument can be a comma-separated list of IP addresses,
a CIDR prefix, or a state filter (C<dead>, C<alive>, C<pending>, C<all>).

Examples:

    # Equivalent:
    clear arp 192.0.2.128/31 192.0.2.130
    clear arp 192.0.2.128-192.0.2.130
    clear arp 192.0.2.128,192.0.2.129,192.0.2.130
    clear arp 192.0.2.128 192.0.2.129 192.0.2.130

    # Tread carefully!
    clear arp alive
    clear arp all

@@ >> clear_ip
= summary
clear state table for given IP address(es)
= description
Clear state table for the given IP address(es).
Each I<IP> argument can be a comma-separated list of IP addresses,
a CIDR prefix, or a state filter (C<dead>, C<alive>, C<pending>, C<all>).

Examples:

    # Equivalent:
    clear ip 192.0.2.128/31 192.0.2.130
    clear ip 192.0.2.128-192.0.2.130
    clear ip 192.0.2.128,192.0.2.129,192.0.2.130
    clear ip 192.0.2.128 192.0.2.129 192.0.2.130

    # Tread carefully!
    clear ip dead
    clear ip alive
    clear ip pending
    clear ip all

@@ ######################################################################
@@ >> dump_status
= summary
dump IP/ARP state to file
= description
Either dump IP/ARP state to I<file>, or signal the daemon to dump to its
"standard" location (user needs sufficient privileges to send signals
to the damon process).

@@ ######################################################################
@@ >> exit
= usage
B<exit>
= summary
disconnect and exit
= description
Disconnect from the arpsponge daemon and exit from B<asctl>.
Synonymous with
L<B<quit>|/quit>.

@@ ######################################################################
@@ >> quit
= summary
alias for L<B<exit>|/exit>
= description
Disconnect from the arpsponge daemon and exit from B<asctl>.
Synonymous with
L<B<exit>|/exit>.

@@ ######################################################################
@@ >> inform
= summary
update ARP entry for I<src_list> at I<dst_list>
= description
Tell the devices at I<dst_list> to update their ARP cache
entries for I<src_list> with the MAC addresses that are in
the arpsponge's own table.

The method by which the I<dst_list> entities are informed is
determined by the value of the C<arp_update_flags> configuration
setting.

The B<asctl> program will expand the I<src_list> and I<dst_list>
arguments and instruct the arpsponge to send update packets for
each I<src> and I<dst> pair. This implies a square complexity.
For large I<dst_list> and/or I<src_list> ranges, it is therefore
highly recommended to insert a delay with L<--delay|/inform_delay>
(see below).

=over

=item B<Example:>

Suppose the arpsponge has 200 "alive" IP addresses in its table and
the following command is issued:

    inform alive about alive

This will result in the arpsponge being instructed to send
S<200 x 199 = 39,800 updates.>

Furthermore, if C<arp_update_flags> is set to C<all> (i.e.
C<reply,request,gratuitous>, then the arpsponge will end up
sending S<39,800 x 3 = 119,400 packets.>

In this particular case, the use of L<--delay|/inform_delay>
should be considered.

=item B<Options:>

=over

=item B<--delay>=I<secs>
X<inform_delay>

Delay I<secs> seconds between subsequent "inform" steps. I<secs>
can be a fractional number (e.g. C<0.1>).

Especially on large ranges of IP addresses, the delay can be
useful to avoid locking the arpsponge with many "inform" requests
as well as to avoid flooding connected stations with lots of
ARP traffic.

=back

=back

@@ ######################################################################
@@ >> load_status
= summary
load IP/ARP state from file
= description
Load IP/ARP state from a dump file.

@@ ######################################################################
@@ >> ping
= summary
"ping" the arpsponge daemon
= description
Ping the arpsponge daemon, display response RTT.

=over

=item B<Options:>

=over

=item B<--count>=I<n>

Send I<n> pings to the arpsponge daemon; I<n> is an integer greater than
zero (0). Default is one (1).

=item B<--delay>=I<secs>

Delay I<secs> between subsequent ping requests to the daemon; I<secs> is
a decimal number greater than or equal to 0.01. The default is one (1)
second.

=back

=back

@@ ######################################################################
@@ >> probe
= summary
send ARP requests for given IP address(es)
= description
Send ARP broadcast requests for the given IP address(es).

Note that B<asctl> only tells the arpsponge to send the requests, i.e.,
it doesn't wait for any replies; these will be caught by the regular
sponge operation.

=over

=item B<Options:>

=over

=item B<--count>=I<n>, B<-c> I<n>

Send I<n> probes to the given IP address(es). The I<n> argument is
an integer greater than zero (0). The default is one (1).

=item B<--delay>=I<secs>, B<-d> I<secs>

Wait for I<secs> between subsequent probe messages. The I<secs> argument
is a decimal number greater than 0.01. The default is one (1) second.

=back

=back

@@ ######################################################################
@@ >> set
= summary
set arpsponge state and parameters
= description
Modify arpsponge IP/ARP state, log, and operational parameters.

@@ >> set_arp_update_flags
= summary
how to force ARP cache updates
= description

Some routers do not update their ARP cache when an IP gets unsponged.
We detect this by looking for traffic destined for our MAC, with a
destination IP that is I<not> ours. If the destination IP is in our local
LAN, we should attempt to update the packet source's ARP cache.

This can be done in three ways:

=over

=item C<reply>

Send an unsollicited unicast reply to I<IP-B>:

  ARP <IP-A> IS AT <MAC-A>

Where I<IP-A> and I<MAC-A> are of the router targeted by the stray packet,
and I<IP-B> is the IP address of the neighbour whose cache needs to be
updated.

=item C<request>

Send an unicast request by proxy (i.e. fake the requestor):

  ARP WHO HAS <IP-B> TELL <IP-A>@<MAC-A>

Where I<IP-B> is the IP address of the neighbour whose cache needs to be
updated.

=item C<gratuitous>

Send a unicast gratuitous ARP request on behalf of I<IP-A> to I<IP-B>:

  ARP WHO HAS <IP-A> TELL <IP-A>@<MAC-A>

Where I<IP-B> is the IP address of the neighbour whose cache needs to be
updated.

=item C<all>, C<none>

All or none of the above, resp.

=back

The methods can be specified as a comma-separated list, e.g.:

   request,reply

Each element can be prefixed by C<!> to negate it, so the following are
equivalent:

   request,reply

   all,!gratuitous

Default value is C<all>.

This value is also used by the L<inform|/inform> command.

@@ >> set_flood_protection
= usage
B<flood_protection> I<rate>
= summary
ignore sources that query above I<rate>
= description
Set an ARP rate threshold in queries/sec above which we ignore
ARP queries from a source IP (default is 3).

In case of an ARP broadcast storm (such as a L2 loop),
it's possible that one or more IP addresses originate large amounts
of (bogus) ARP queries.

As an example, suppose we set flood protection to B<3>, and I<SRC_IP>
sends over 100 ARP queries/sec for I<DST_IP>. Rather than putting
I<DST_IP> in I<PENDING> mode after a few second of this, we would check
the ARP rate of I<SRC_IP>, see that it exceeds 3, and immediately
reduce the queue back to 1.

See also L<B<set max_rate>|/set_max_rate>.

The I<rate> parameter is a non-negative decimal number
denoting queries I<per second>.

@@ >> set_ip
= summary
set arpsponge IP/ARP state
= description
Modify arpsponge IP/ARP state.

@@ >> set_ip_alive
= summary
unsponge given IP address(es)
= description
Unsponge the given IP address(es); see also L<B<unsponge>|/unsponge>.

Optionally associate the given IP address(es) with MAC address I<mac>.

@@ >> set_ip_dead
= summary
sponge given IP address(es)
= description
Sponge the given IP address(es), i.e. answer ARP requests on their behalf.

@@ >> set_ip_mac
= summary
set the MAC address for given IP address(es) in the ARP table
= description
Same as L<B<set ip IP alive>|/set_ip_alive> (MAC address is mandatory).

@@ >> set_ip_pending
= summary
set given IP address(es) in a pending state
= description
Set the given IP address(es) in a pending state, given by the optional
I<state> argument. Default I<state> is 0.

@@ >> set_log_level
= usage
B<log_level> I<threshold>
= summary
set the log threshold level
= description
Specify the threshold for logging.
Only events of severity I<threshold> and
higher are logged.

In order of highest to lowest severity,
the I<threshold> levels are:

=over

=item B<emerg> (B<emergency>)

=item B<alert>

=item B<crit> (B<critical>)

=item B<err> (B<error>)

=item B<warning> (B<warn>)

=item B<notice>

=item B<info>

=item B<debug>

=back

For instance, if the I<threshold> is set to B<warn>, all events of
severity I<warn> and higher (up to B<emerg>) will be logged; B<notice>
and lower will be suppressed.

See also L<syslog(3)>, L<logger(1)>, L<journalctl(1)>.

@@ >> set_log_mask
= usage
B<log_mask> [B<!>|B<+>]I<event>,...
= summary
set the log event mask
= description
Specify a comma-separated list of events that
should be logged by the daemon (default: B<all>).

Specify which event types should be logged by the B<arpsponge>
daemon.
Some events can occur very often and it can be useful to filter
The default value is B<all>,
meaning that all event classes are logged by default.

The following event classes exist:

=over

=item B<io>

I/O related events (broken pipes, disconnections, read failures, etc.).

=item B<alien>

The "misplaced ARP" events. When multiple subnets are active on a single
LAN, it may be prudent to filter this one out.

Note that ARP queries for the network base address and broadcast address
are also considered "alien" and will be logged as such.

=item B<spoof>

Messages about "spoofed" ARP packets, i.e. where the Ethernet source
is different than the ARP header's "source hardware address".

=item B<static>

Warnings about traffic coming from a statically sponged address.

=item B<sponge>

Sponge events (sponge/unsponge/pending/clear, etc.)

=item B<ctl>

Control socket events (connect/disconnect, commands).

=item B<state>

Daemon state events.

=back

The classes can be specified as a comma-separated list, for example:

   io,alien,spoof

If a class starts with a C<+>, it is added to the current mask, if
it starts with a C<!>, it is subtracted from the current mask.

If the first class in the list does not start with either a C<+> or C<!>,
then the mask is reset to the class, i.e.:

   io,+alien

Will set the mask to C<io> and C<alien> only, while:

   +io,+alien

Will add C<io> and C<alien> to the current mask.

The default value is C<all>.

@@ >> set_max_pending
= summary
set maximum number of unanswered probes
= description
Set the maximum number of unanswered probes before a "pending" IP
is sponged.

@@ >> set_max_rate
= usage
B<max_rate> I<rate>
= summary
set the maximum ARP rate
= description
Set the maximum average ARP query rate in queries/min.
If, after applying L<I<flood protection>|/set_flood_protection>,
the ARP queue (see L<B<set queuedepth>|/set_queuedepth>)
is full,
and the average rate of incoming queries per minute exceeds I<rate>,
we move the target IP to I<PENDING> state.

The I<rate> parameter is a non-negative decimal number
denoting queries I<per minute>.

@@ >> set_passive_mode
= usage
B<passive_mode> I<bool>
= summary
enable/disable passive mode
= description
Turn passive mode on or off.
In passive mode, the sponge will not source any ARP probes from its
own IP address.

Accepts B<true>/B<false>, B<on>/B<off>, B<yes>/B<no> as a value for
I<bool>.

@@ >> set_proberate
= usage
B<proberate> I<rate>
= summary
set the outgoing ARP rate
= description
Set an upper limit for the rate at which the sponge sends ARP queries.
Used for sweeping and probing pending addresses.

The I<rate> is a decimal number greater than zero.

@@ >> set_queuedepth
= usage
B<queuedepth> I<depth>
= summary
set the size of the ARP backlog
= description
Set the number of unanswered ARP queries over which to calculate the
average query rate for an IP address (minimum is 1, default is 1000).

See also L<B<set max_rate>|/set_max_rate>.

@@ ######################################################################
@@ >> show
= summary
show arpsponge information
= description
Show arpsponge IP/ARP state, log, and operational parameters.

@@ >> show_arp
= summary
show ARP table for given IP address(es)
= description
Show ARP table entries for the given IP address(es).

@@ >> show_ip
= summary
show state table for given IP address(es)
= description
Show state table for the given IP address(es).

@@ >> show_log
= summary
show daemon log
= description
Show daemon log. If I<nlines> is given, show the I<nlines> most recent
log lines.

@@ >> show_parameters
= summary
show arpsponge daemon parameters
= description
Show configuration parameters of the running arpsponge daemon.

@@ >> show_status
= summary
show arpsponge status summary
= description
Show a summary of the status of the running arpsponge daemon.

@@ >> show_uptime
= summary
show arpsponge uptime
= description
Show B<arpsponge> uptime.

@@ >> show_version
= summary
show version information
= description
Show B<asctl> version information.

@@ ######################################################################
@@ >> sponge
= summary
sponge given IP address(es)
= description
Sponge the given IP address(es); see also C<set ip dead>.

@@ ######################################################################
@@ >> unsponge
= summary
unsponge given IP address(es)
= description
Unsponge the given IP address(es); see also C<set ip alive>.

@@ ######################################################################
@@ END

__END__

    'set learning $secs' => {
        '?'        => 'Switch to/out of learning mode.',
        '$secs'    => { type=>'int', min=>0 }, },
    'set dummy $bool' => {
        '?'        => 'Enable/disable DUMMY mode.',
        '$bool'    => { type=>'bool' }, },
    'set sweep_age $secs' => {
        '?'        => 'Set sweep/probe parameters.',
        '$secs'    => { type=>'int', min=>1 }, },
    'set sweep_period $secs' => {
        '?'        => 'Set sweep/probe parameters.',
        '$secs'    => { type=>'int', min=>0 }, },
    'set sweep_skip_alive $bool' => {
        '?'        => 'Enable/disable sweeping of ALIVE addresses.',
        '$bool'    => { type=>'bool' }, },
