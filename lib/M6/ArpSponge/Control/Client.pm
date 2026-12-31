##############################################################################
#
# ARP sponge control socket.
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
package M6::ArpSponge::Control::Client;

use 5.024;
use warnings;

use Moo;

use Carp                    qw( croak );
use Types::Standard         qw( ArrayRef Int );
use Types::Common::Numeric  qw( PositiveOrZeroInt );

use namespace::clean;

extends 'M6::ArpSponge::Control';

has log_buffer => (
    is       => 'ro',
    isa      => ArrayRef,
    default  => sub { [] },
    init_arg => undef,
);

has max_log_lines => (
    is       => 'rw',
    isa      => PositiveOrZeroInt,
    default  => sub { M6::ArpSponge::Defaults->MAX_LOG_LINES },
    trigger  => sub {
        my ($self, $max_lines) = @_;
        my $log = $self->log_buffer;
        if ($log->@* > $max_lines) {
            splice($log->@*, 0, $log->@* - $max_lines);
        }
    }
);


# @lines = $handle->_store_log_event($log_record)
#
#   Store the $log_record in the internal circular buffer.
#
sub _store_log_event {
    my ($self, $log_record) = @_;

    my $log = $self->log_buffer;

    my $max_lines = $self->max_log_lines;

    if ($max_lines) {
        if ($log->@* >= $max_lines) {
            splice($log->@*, 0, $log->@* - $max_lines + 1);
        }
        push $log->@*, $log_record;
    }
}


# $handle->clear_log_buffer;
#
#   Clear the internal log buffer.
#
sub clear_log_buffer {
    my ($self) = @_;
    $self->log_buffer->@* = ();
    return;
}


# @lines = $handle->read_log_data;
#
#   Read logging data (only) from $handle. Default is to block for input,
#   but can be overridden with "-blocking => 0".
#
#   Returns a hash ref. on success: { time => Num, msg => Str }
#
sub read_log_data {
    my ($self, %args) = @_;
    $args{blocking} = 1 if !exists $args{blocking};

    my @lines;

    $self->set_error('');

    my $buf = $self->getline(%args);
    return if !defined $buf;

    my $data = $self->js_decode(
        $buf => (
            type => 'HASH',
            keys => ['log'],
        ),
    ) or return;

    my $log = $data->{log};
    if (ref $log ne 'HASH') {
        return $self->set_error("'log' is not a HASH: $log");
    }
    return $log;
}


# $data = $handle->_get_response;
#
#   Wrapper around "getline" on a control handle.
#   Reads lines, storing "log" objects until it hits something that
#   is not a log object.
#
#   That object is checked to see if it is a valid server response.
#
#   Returns undef on EOF or error, the response object
#   otherwise.
#
sub _get_response {
    my ($self) = @_;

    while (defined (my $buf = $self->getline)) {
        chomp($buf);
        $self->set_error('');
        my $data = $self->js_decode(
            $buf => (
                type => 'HASH',
                keys => ['log', 'success']
            ),
        );

        if (!$data) {
            print STDERR "\n** Bad server response!\n",
                         "Error: ", $self->error, "\n",
                         "Raw text: $buf\n";
            return;
        }

        if (exists $data->{log}) {
            $self->_store_log_event($data);
            next;
        }
        return $data;
    }
}

sub open_connection {
    my ($self) = @_;
    return if !$self->open_socket(Peer => 1);
    my $reply = $self->_get_response;
    return if !$reply;
    if (!$reply->{success}) {
        my $err = $reply->{error} // 'unknown error';
        return $self->set_error($err);
    }
    return $reply->{result};
}

# $reply = $handle->send_command(action => $action, ...);
#
#   Sends $command to the remote end and waits for the answer.
#   Returns the answer (skipping any "log" records). Returns
#   undef on error, in which case the connection is considered to
#   be lost.
#
sub send_command {
    my ($self, %arg) = @_;

    if (!exists $arg{action} || $arg{action} !~ /^[\w]+$/) {
        croak "send_command: no 'action' parameter!";
    }

    my $serialised = $self->js_encode(\%arg);

    $self->send_data($serialised."\n") || return;

    return $self->_get_response;
}

1;

__END__

=encoding utf8

=head1 NAME

M6::ArpSponge::Control::Client - client part of arpsponge control

=head1 SYNOPSIS

 use M6::ArpSponge::Control::Client;

 $client = M6::ArpSponge::Control::Client->new(fname => $socket_file);
 
 $status_info = $client->open_connection(max_clients => 5);

 $reply = $client->send_command(action => 'get_status');

 if (!defined $reply) {
    if ($err = $client->error) {
        say STDERR "Server error: $err";
    }
    say STDERR "Server disconnected";
    $client->close;
 }

 if (!$reply->{success}) {
    say STDERR "Command error: ", $reply->{error};
 }

=head1 DESCRIPTION

This module implements the client side of the
L<arpsponge(1)|arpsponge>
control connection.

=head1 CONSTRUCTORS

=over

=item B<new> ( I<%ARGS> )
X<new>

Create a new object instance and return a reference to it.
Because this object inherits from
L<IO::Socket(3perl)|IO::Socket.3perl>,
we must keep the same semantics for the arguments.

The L</create_client> method is preferred.

=item B<create_client> ( I<SOCKNAME> )
X<create_client>

Create a new client instance, connecting to I<SOCKNAME> and return
a reference to the client object.

On error, returns C<undef> and sets the module's error field.

=back

=head1 ACCESSORS

=head1 METHODS

=over

=back

=head1 EXAMPLE

See the L</SYNOPSIS> section.

=head1 SEE ALSO

L<arpsponge>(1)|arpsponge>,
L<asctl>(1)|asctl>,
L<IO::Socket(3perl)|IO::Socket.3perl>,
L<M6::ArpSponge::Asctl::App>(3perl)|M6::ArpSponge::Asctl::App.3perl>.
L<M6::ArpSponge::Control(3perl)|M6::ArpSponge::Control.3perl>,
L<M6::ArpSponge::Control::Server(3perl)|M6::ArpSponge::Control::Server.3perl>,

=head1 AUTHORS

Steven Bakker at AMS-IX (steven.bakker@ams-ix.net).

=head1 COPYRIGHT

Copyright E<copy> 2011-2016, AMS-IX B.V.
Distributed under GPL and the Artistic License 2.0.
