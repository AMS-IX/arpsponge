#===============================================================================
#
#       Module:  M6::ArpSponge::Asctl::App::Settings
#
#  Description:  check command line for asctl(1)
#
#       Author:  Steven Bakker (SB), <Steven.Bakker@ams-ix.net>
#      Created:  2025-09-09
#
#   Copyright (c) 2025 AMS-IX B.V.; All rights reserved.
#
#   This module is free software; you can redistribute it and/or modify
#   it under the same terms as Perl itself. See "perldoc perlartistic."
#
#   This software is distributed in the hope that it will be useful,
#   but WITHOUT ANY WARRANTY; without even the implied warranty of
#   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
#
#===============================================================================

package M6::ArpSponge::Asctl::App::Settings;

use 5.024;
use warnings;

use Moo;
use Carp                        qw( confess );
use Types::Standard             qw( Str HashRef );
use Data::Dump                  qw( dump );
use FindBin;
use Getopt::Long                qw( GetOptionsFromArray :config bundling );
use NetAddr::IP                 qw( :lower );
use Pod::Usage;
use Pod::Find                   qw( pod_where );

use M6::ArpSponge::Defaults;
use M6::ArpSponge::Util         qw( :all );

use namespace::clean;

###############################################################################
my $PROG      = $FindBin::Script;
my $VERSION   = M6::ArpSponge::Defaults->VERSION;
my $RUN_DIR   = M6::ArpSponge::Defaults->RUN_DIR;
my $USAGE_MSG = "Try '$PROG --help' for more information.\n";

sub version   { return $VERSION   }
sub usage_msg { return $USAGE_MSG }
sub prog_name { return $PROG      }

has hash => (
    is      => 'rwp',
    isa     => HashRef,
    default => sub { {} },
);

has _error => (
    is => 'rw',
    isa => Str,
    default => sub { '' },
);

sub error { $_[0]->_error() }
sub _set_error {
    my ($self, @msg) = @_;
    $self->_error(join('', @msg));
    return;
}

###############################################################################

sub default_options {
    return (
        'debug'         => 0,
        'quiet'         => 0,
        'socket'        => undef,
        'test'          => 0,
        'verbose'       => 0,
        'output_format' => 'native',
    );
}

sub parse_command_line {
    my ($self, %arg) = @_;

    $self->_set_error('');

    my $args = $arg{args} // [];

    my %opt = $self->default_options;

    my @getopt_errors;
    my $opt_command;

    my ($interface, $output_format);
    my $rundir = M6::ArpSponge::Defaults->RUN_DIR;

    my $getopt_ok = eval {
        local $SIG{__WARN__} = sub {
            push @getopt_errors, @_;
        };

        GetOptionsFromArray($args, \%opt,
            'command|c=s'   => sub {
                $opt_command = $_[1];
                die('!FINISH');
            },
            'debug|d',
            'interface|i=s'     => \$interface,
            'quiet|q',
            'output-format|F=s' => \$output_format,
            'rundir|r=s'        => \$rundir,
            'socket|s=s',
            'test|n',
            'verbose|v+',

            'version|V' => sub {
                printf("%s (%s) %s\n",
                    $PROG, M6::ArpSponge::Defaults->NAME, $VERSION);
                exit 0;
            },
            'help|h' => sub { pod2usage(
                -exitstatus => 0,
                -verbose => 0,
                -input => pod_where({-inc => 1},
                                    'M6::ArpSponge::Asctl::App::Doc::asctl'),
            ) },
            'manual' => sub { pod2usage(
                -exitstatus => 0,
                -verbose => 2,
                -input => pod_where({-inc => 1},
                                    'M6::ArpSponge::Asctl::App::Doc::asctl'),
            ) },
        );
    };

    if (!$getopt_ok) {
        my $error;
        if (@getopt_errors) {
            chomp($error = lcfirst join('', @getopt_errors));
        }
        else {
            $error = "UNKNOWN GetOptionsFromArray() error";
        }
        return $self->_set_error($error);
    }

    if (defined $opt_command) {
        unshift $args->@*, $opt_command;
    }

    $opt{verbose} += $opt{debug};

    if (defined $output_format) {
        if ($output_format =~ /^(json|yaml|native|raw)$/i) {
            $opt{output_format} = lc $output_format;
        }
        else {
            die "$FindBin::Script: ",
                "invalid --output-format '$output_format'\n";
        }
    }

    my $sockname = $opt{socket};
    if (defined $sockname) {
        if (defined $interface) {
            die "$FindBin::Script: ",
                "--socket and --interface are mutually exclusive\n";
        }
    }
    elsif (defined $interface) {
        $sockname = "$rundir/$interface/control";
    }
    else {
        for my $entry (glob("$rundir/*")) {
            if (-S "$entry/control") {
                $sockname = "$entry/control";
                last;
            }
        }
        if (!defined $sockname) {
            my $err = "$FindBin::Script: "
                    . "cannot find sponge instance in $rundir\n";
            if ($opt{test}) {
                warn "** WARN: $err";
                $sockname = '/dev/null';
            }
            else {
                die $err;
            }
        }
    }

    $opt{socket} = $sockname;
    $self->_set_hash(\%opt);
    return 1;
}

sub BUILD {
    my ($self, $args) = @_;
    if ($args->{args}) {
        $self->parse_command_line(
            args => $args->{args},
        );
    }
}

1;

__END__

=encoding utf8

=head1 NAME

M6::ArpSponge::App::Settings - check command line for arpsponge(1)

=head1 SYNOPSIS

 use M6::ArpSponge::App::Settings;

 $settings = M6::ArpSponge::App::Settings->new( args => \@ARGV );

 $settings = M6::ArpSponge::App::Settings->new();

 $settings->parse_command_line( args => \@ARGV )
    or die $settings->error;

 say "program: ", $settings->prog_name;
 say "version: ", $settings->version;
 say "usage:   ", $settings->usage_msg;

 my $hash = $settings->hash;
 for my $k (sort keys $hash->%*) {
    say "$k = $hash->{$k}";
 }

=head1 DESCRIPTION

B<M6::ArpSponge::App::Settings>
provides an interface to parse command line arguments for
L<arpsponge(1)|arpsponge.1>.

It checks for the presence of required parameters and the
validity of all supplied options and arguments.

This class is used by
L<M6::ArpSponge::App(3)|M6::ArpSponge::App.3>'s
B<new_from_cli>
and is of little use outside of that context.

=head1 CONSTRUCTORS

=head2 new

  $OBJ = M6::ArpSponge::App::Settings->new();
  $OBJ = M6::ArpSponge::App::Settings->new(args => \@argv);

Creates a new object instance.

If the C<args> parameter is provided, the
L<B<parse_command_line>|/parse_command_line>
method is called on the newly created instance.

Returns a reference to the newly created instance.

=head1 METHODS

=head2 default_options

  %HASH = M6::ArpSponge::App::Settings->default_options;
  %HASH = $OBJ->default_options;

Return the default values for all valid command line options.
Options are named without the leading hyphen(s).

=head2 error

Returns the latest error from
L<B<parse_command_line>|/parse_command_line>.

=head2 hash

  $HASH = $OBJ->hash;

Returns a HASHREF that holds all the program options.
The hash contains an entry for every valid command line option.
Command line options are translated to keys as follows:

=over

=item 1.

The name is translated to lowercase.

=item 2.

Any leading hyphens (C<->) are stripped.

=item 3.

Any remaining hyphens (C<->) are translated to underscore (C<_>).

=back

This means that the value for C<--max-arp-age> can be retrieved
under the key C<max_arp_age>.

The key names correspond to accessor names in
L<B<M6::ArpSponge::App>(3)|M6::ArpSponge::App>.

=head2 parse_command_line

  $BOOL = $OBJ->parse_command_line(args => \@ARGS);

Parses the command line arguments contained in I<@ARGS>.
The elements of I<@ARGS> are consumed as they are parsed,
so if it is important to keep the original argument list,
make sure to copy it first, for example:

  $settings->parse_command_line(args => [@ARGV]);

Upon success, the values are stored in
I<$OBJ>'s L<B<hash>|/hash> attribute,
the object's L<B<error>|/error> attribute is cleared,
and the function returns true.

Upon failure,
the object's L<B<error>|/error> attribute is set
and the function returns false.

=head2 prog_name

    $STR = M6::ArpSponge::App::Settings->prog_name;
    $STR = $OBJ->prog_name;

Returns the program name.

=head2 usage_msg

    $STR = M6::ArpSponge::App::Settings->usage_msg;
    $STR = $OBJ->usage_msg;

Returns a wummary usage hint to be printed in diagnostics,
along the lines of
"Try '<PROG_NAME> --help' for more information".

=head2 version

    $STR = M6::ArpSponge::App::Settings->version;
    $STR = $OBJ->version;

Returns the program version string
(see L<B<$M6::ArpSponge::VERSION>|M6::ArpSponge>).

=begin MOO-INTERNALS

=head2 Moo Internals
X<BUILD>

Moo internal.

=end MOO-INTERNALS

=head1 EXAMPLES

Use of L<B<default_options>|/default_options>:

  use M6::ArpSponge::App::Settings;

  my $settings = M6::ArpSponge::App::Settings->new();

  $settings->parse_command_line(args => \@ARGV)
    or die $settings->error."\n";

  my %defaults = $settings->default_options;
  for my $k (sort keys %defaults) {
    my $val  = $defaults{$k};
    printf("%-20s : %s\n", $k, $defaults{$k} // '(undef)');
  }


=head1 SEE ALSO

L<M6::ArpSponge(3)|M6::ArpSponge.3>,
L<M6::ArpSponge::App(3)|M6::ArpSponge::App.3>,
L<arpsponge(1)|arpsponge>

=head1 AUTHOR

Steven Bakker E<lt>Steven.Bakker@ams-ix.netE<gt>, AMS-IX B.V.; 2025.

=head1 COPYRIGHT AND LICENSE

Copyright (c) 2025 AMS-IX B.V.; All rights reserved.

This module is free software; you can redistribute it and/or modify
it under the same terms as Perl itself. See "perldoc perlartistic."

This software is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
