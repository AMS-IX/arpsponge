##############################################################################
#
# ARP sponge control socket, base class.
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
package M6::ArpSponge::Control;

use 5.024;
use warnings;

use Moo;
use Carp                qw( croak );
use IO::Socket::UNIX;
use JSON::MaybeXS;
use List::Util          qw( first );
use Types::Standard     qw( InstanceOf Maybe Object Str );

use namespace::clean;

our $VERSION = '0.03';

has fh => (
    is       => 'rwp',
    isa      => Maybe[InstanceOf['IO::Socket::UNIX']],
    init_arg => undef,
);

has fname => (
    is       => 'ro',
    isa      => Str,
    required => 1,
);

has _js => (
    is      => 'ro',
    isa     => Object,
    builder => sub {
        JSON::MaybeXS->new(pretty => 0, canonical => 0);
    }
);

has error => (
    is       => 'rwp',
    isa      => Maybe[Str],
    init_arg => undef,
);

sub open_socket {
    my ($self, %arg) = @_;

    if (exists $arg{Local}) {
        croak "open_socket: cannot have both 'Peer' and 'Local' parameters"
            if exists $arg{Peer};
        $arg{Local} = $self->fname;
    }
    else {
        $arg{Peer} = $self->fname;
    }

    if ($self->fh) {
        $self->close;
    }

    my $fh = IO::Socket::UNIX->new(
        %arg,
        Type   => SOCK_STREAM,
    ) or return $self->set_error($!);

    $self->_set_fh($fh);
    return $fh;
}

sub close {
    my ($self) = @_;
    local($::SIG{PIPE}) = 'IGNORE';
    if ($self->fh) {
        close $self->fh;
        $self->_set_fh(undef);
    }
    return;
}

sub set_error {
    my ($self, @args) = @_;
    my $msg;
    if (defined $args[0]) {
        $msg = join('', @args);
    }
    else {
        $msg = '';
    }
    $self->_set_error($msg);
    return;
}

# $handle = $handle->send_data("something\n", ...);
#
#   Wrapper around "print" on the socket handle. Adds a newline
#   at the end, if there isn't already one.
#
#   This catches SIGPIPE for when the remote end has disconnected.
#   In case of a SIGPIPE or other error, this will return false,
#   otherwise it will return true.
#
#       $handle->send_data("hello world\n");
#       $handle->send_data("hello world");
#       $handle->send_data("hello", " world\n");
#
sub send_data {
    my ($self, @args) = @_;
    my $data = join('', @args);

    my $fh = $self->fh
        or croak("send_data: attempt to write to 'undef' socket");

    local($::SIG{PIPE}) = 'IGNORE';

    # Make sure to turn on blocking mode for printing large
    # buffers.
    $self->fh->blocking(1);

    # Make sure we end with a single newline, all other newlines
    # will be replaced with a space.
    $data =~ s/\n+$//;
    $data =~ s/\n+/ /g;
    if ($self->fh->print($data."\n")) {
        return !!1;
    }

    my $err = length($!) ? $! : 'unknown error';
    $self->set_error(
        "write to socket fd #".$self->fh->fileno." failed: $err"
    );
    return !!0;
}

# $data = $handle->getline(blocking => $blocking);
#
#   Fetch a line from $handle's socket. If $blocking is 0, then we first
#   check if there is at least 1 character available for reading.
#   If so, we will block until we have read the whole line, otherwise
#   we return an empty string.
#
#   Return undef on error.
#
sub getline {
    my ($self, %arg) = @_;

    my $fh = $self->fh
        or croak("getline: attempt to read from 'undef' socket");

    my $blocking = exists $arg{blocking} ? $arg{blocking} : 1;

    if ($blocking) {
        $fh->blocking(1);
        my $buf = $fh->getline();
        if (!defined $buf) {
            return $self->set_error($!);
        }
        return $buf;
    }

    # Non-blocking mode line read.
    #
    # Read the first character in non-blocking mode.
    # If there's nothing on the socket, then we return
    # undef; otherwise, we turn on blocking mode and read
    # the rest of the line.

    $fh->blocking(0);
    my $buf;
    my $n = $fh->read($buf, 1);

    if (!defined $n) {
        $self->set_error($!);
        $buf = undef;
    }
    elsif ($n == 0) {
        $buf = '';
    }
    elsif ($buf ne "\n") {
        $fh->blocking(1);
        my $rest = $fh->getline();
        if (defined $rest) {
            chomp($buf .= $rest);
        }
        else {
            $self->set_error($!);
            $buf = undef;
        }
    }
    return $buf;
}

sub js_encode {
    my ($self, $data) = @_;
    $self->_js->encode($data);
}

sub js_decode {
    my ($self, $text, %arg) = @_;

    my ($type, $keys) = @arg{qw( type keys )};

    my $data = eval {
        $self->_js->decode($text);
    };
    if ($@) {
        chomp(my $err = $@ =~ s{ at .*? line \d+\.\Z}{}sr);
        return $self->set_error("malformed JSON: $err");
    }
    return $data if !defined $type;

    my $t = ref $data || 'SCALAR';

    if ($t ne $type) {
        my $gt = lc $t;
        my $ga = $gt =~ /^[aeiou]/ ? 'an' : 'a';
        my $et = lc $type;
        my $ea = $et =~ /^[aeiou]/ ? 'an' : 'a';
        return $self->set_error("expected $ea $et; got $ga $gt instead");
    }

    if ($t eq 'HASH' && $keys) {
        if (!first { exists $data->{$_} } $keys->@*) {
            my $klist =
                $keys->@* > 1
                    ? "one of (".join(', ', map { "'$_'" } $keys->@*).")"
                    : qq{'$keys->[0]'};
            return $self->set_error("expected $klist in object");
        }
    }
    return $data;
}

1;

__END__

=encoding utf8

=head1 NAME

M6::ArpSponge::Control - base class for arpsponge control communications

=head1 SYNOPSIS

 package SomeSocket;

 use Moo;

 extends 'M6::ArpSponge::Control';

 ...

=head1 DESCRIPTION

This module implements the basis of a simple client/server
protocol for controlling the ARP sponge using (UNIX domain)
sockets.

This object class is only supposed to be used as a base class
from which other (usable) classes are derived, see
L<M6::ArpSponge::Control::Server(3perl)|/M6::ArpSponge::Control::Server>
and
L<M6::ArpSponge::Control::Client(3perl)|/M6::ArpSponge::Control::Client>.

It is a fairly thin wrapper around an
L<IO::Socket::UNIX>(3perl)|IO::Socket::UNIX.3perl> object
implementing some defaults and handling exceptions (most
notably the SIGPIPE when writing to a disconnected peer).

=head1 CONSTRUCTORS

=over

=item B<new>

   $OBJ = M6::ArpSponge::Control->new( fname => Str );

The constructor returns a valid
B<M6::ArpSponge::Control> object reference.

Note that the underlying socket has not been opened yet,
so nothing useful can be done with the object at this point
(attempts to call
L<getline()|/getline>
or
L<send_data()|/send_data>
will result in an exception).

=back

=head1 ACCESSORS

=over

=item B<fname>

    $FNAME = $OBJ->fname;

The connection's UNIX socket filename.

=item B<fh>

    $FH = $OBJ->fh;

The connection's
L<IO::Socket::UNIX(3perl)|IO::Socket::UNIX.3perl>
handle.

=item B<js_encode>

    $TEXT = $OBJ->js_encode($DATA_REF);

Encodes the I<$DATA_REF> reference to a JSON string.
The resulting string is a single line of text, suitable
for transmitting via L<send_data()|/send_data>.

=item B<js_decode>

    $DATA_REF = $OBJ->js_decode($JSON_TEXT);

    $DATA_REF = $OBJ->js_decode(
        $JSON_TEXT,
        type => Str,
        keys => ArrayRef,
    );

Decodes the I<$JSON_TEXT> to a Perl data structure.
If successful, returns the a reference to the decoded data.
On error, sets the object's L<error()|/error> attribute and returns C<undef>.

The optional C<type> and C<keys> parameters can be used to apply basic
checks on the resulting data:

=over

=item C<type> =E<gt> {B<ARRAY|HASH|SCALAR>}

The data structure should be either an ArrayRef, a HashRef,
or a (non-reference) scalar value.

=item C<keys> =E<gt> I<ArrayRef>

Only used if the resulting data type is a HashRef.
Specifies a list of hash keys,
at least one of which must be present.

=back

=back

=head1 METHODS

=over

=item B<open_socket>

   # Server
   $SOCKET_FH = $OBJ->open_socket(Local => VAL, ...);

   # Client
   $SOCKET_FH = $OBJ->open_socket();
   $SOCKET_FH = $OBJ->open_socket(Peer => VAL, ...);

Initialise the internal socket L<B<fh>|/fh>.
This is a thin wrapper around the
L<IO::Socket::UNIX(3perl)|IO::Socket::UNIX.3perl>
constructor.

The method accepts the same arguments as
L<IO::Socket::UNIX(3perl)|IO::Socket::UNIX.3perl>'s
B<new> constructor,
with overrides for the following parameters:

    Type       => SOCK_STREAM
    Local|Peer => $self->fname

It is necessary to specify either C<Local> or C<Peer>,
but the I<value> of the parameter does not matter:
it will be replaced by the value of the L<fname()|/fname>
attribute.

Returns the L<IO::Socket::UNIX(3perl)|IO::Socket::UNIX.3perl>
handle on success, C<undef> on error. On error, the object's
L<error()|/error> attribute will contain a diagnostic message.

This method should really only be called by derived classes,
see
L<M6::ArpSponge::Control::Server(3perl)|M6::ArpSponge::Control::Server.3perl>
and
L<M6::ArpSponge::Control::Client(3perl)|M6::ArpSponge::Control::Client.3perl>

=item B<close>

    $OBJ->close;

Close the control socket. Does nothing if the socket was not opened yet.

=item B<error>
X<error>

    $ERR_STRING = $OBJ->error;

Returns the most recent error diagnostic for I<$OBJ>.

=item B<set_error> ( I<MESSAGE>, ... )
X<set_error>

Set the object's error diagnostic.
Always returns undef/empty list, so it can be used efficiently as:

    if ($some_error) {
        return $self->set_error("something bad happened: $!");
    }

=item B<send_data> ( I<DATA>, ... )
X<send_data>

Wrapper around C<print()>, writing the I<DATA> arguments to the
remote end.

This catches SIGPIPE for when the remote end has disconnected.
In case of a SIGPIPE or other error, this will return false,
otherwise it returns true.

Equivalent:

    $handle->send_data("hello world\n");
    $handle->send_data("hello", " world\n");

All arguments are concatenated and the resulting string is subject
potentially modified to ensure that there is only one newline in
the whole string, and only at the very end:

=over

=item *

Duplicate newlines at the end are removed.

=item *

Any embedded newlines (that is, not at the end) are replaced by a space.

=item *

A newline is appended if it is not already there.

=back

The result is then sent to the other side.

=item B<getline>
X<getline>

    $LINE = SERVER->getline;
    $LINE = SERVER->getline( blocking => BOOL );

Wrapper around C<getline()> on a control socket.
Returns C<undef> if there is no data (or an error occurs),
otherwise returns the line with the newline stripped.

This normally implements a blocking read on the socket.

Specify a false value for the B<blocking> parameter
if you want the call to be non-blocking;
a non-blocking read will attempt to read one character in
non-blocking mode, returning immediately if there is nothing
available. Otherwise, it will read the rest of the line
(up to, and including, the next newline) in blocking mode.

=back

=head1 EXAMPLE

See the L</SYNOPSIS> section.

=head1 SEE ALSO

L<arpsponge(1)|arpsponge>,
L<asctl(1)|asctl>,
L<IO::Socket::UNIX(3perl)|IO::Socket::UNIX.3perl>,
L<JSON::MaybeXS(3perl)|JSON::MaybeXS.3perl>)
L<M6::ArpSponge::Control(3perl)|M6::ArpSponge::Control.3perl>,
L<M6::ArpSponge::Control::Client(3perl)|M6::ArpSponge::Control::Client.3perl>,
L<M6::ArpSponge::Control::Server(3perl)|M6::ArpSponge::Control::Server.3perl>

=head1 AUTHORS

Steven Bakker at AMS-IX (steven.bakker@ams-ix.net).

=head1 COPYRIGHT

Copyright E<copy> 2011-2016, AMS-IX B.V.
Distributed under GPL and the Artistic License 2.0.
