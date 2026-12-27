###############################################################################
package M6::ArpSponge::App::HostInfo;

use 5.024;
use warnings;

use Moo;

use M6::ArpSponge;

our $VERSION = $M6::ArpSponge::VERSION;

use Scalar::Util                qw( blessed );
use M6::ArpSponge::Defaults;
use M6::ArpSponge::NetPacket    qw( :const );
use M6::ArpSponge::Util         qw( :all );

use namespace::clean;

has device => ( is => 'ro', required => 1 );

has my_ip => (
    is       => 'lazy',
    init_arg => undef,
    builder  => sub { $_[0]->get_ip },
);

has my_mac => (
    is       => 'lazy',
    init_arg => undef,
    builder  => sub { $_[0]->get_mac },
);

has my_ip_all => (
    is => 'lazy',
    init_arg => undef,
    builder => sub { [ sort $_[0]->get_ip_all ] },
);

has _ip_all => (
    is       => 'lazy',
    init_arg => undef,
    builder  => sub { return { map { $_ => 1 } $_[0]->my_ip_all->@* } }
);

sub is_my_ip        { defined $_[0]->_ip_all->{$_[1]} }
sub is_my_ip_s      { defined $_[0]->_ip_all->{ip2hex($_[1])} }

sub my_ip_s         { return hex2ip($_[0]->my_ip)     }
sub my_mac_s        { return hex2mac($_[0]->my_mac)   }

###############################################################################
# $hex_mac = $obj->get_mac;
# $hex_mac = $obj->get_mac($device);
# $hex_mac = $obj->get_mac($device);
#
#   Return MAC address for device $device.
#
###############################################################################
sub get_mac {
    my $dev = pop @_;
    if (blessed($dev)) {
        $dev = $dev->device;
    }

    my @cmd = $^O =~ /linux/i
                ? (M6::ArpSponge::Defaults->IP_CMD, qw(link show dev), $dev)
                : (M6::ArpSponge::Defaults->IFCONFIG, $dev);

    read_from_pipe(\@cmd, \(my $stdout), undef);
    $stdout //= '';
    if ($stdout =~ m{^ \h* (?:link/)? ether \h+ (?<mac> [\da-f:]+) }mxi) {
        return mac2hex($+{mac});
    }
    return ETH_ADDR_NONE;
}

###############################################################################
# @ip = $ojbj->get_ip_all;
#
#   Return all IP addresses for all devices. This includes all
#   addresses configured on "sub" interfaces as well.
#
###############################################################################
sub get_ip_all {
    my @cmd = $^O =~ /linux/i
                ? (M6::ArpSponge::Defaults->IP_CMD, qw(-4 address show))
                : (M6::ArpSponge::Defaults->IFCONFIG, qw(-a));

    read_from_pipe(\@cmd, \(my $stdout), undef);
    $stdout //= '';
    my @ip_str = $stdout =~ m{^.*inet \h+ (?: addr: \h*)? ([\d.]+)}mxig;
    return map { ip2hex($_) } @ip_str;
}

###############################################################################
# $ip = $obj->get_ip;
# $ip = $obj->get_ip($device);
# $ip = get_ip($device);
#
#   Return IP address for device $device, or '0.0.0.0' if none.
#
###############################################################################
sub get_ip {
    my $dev = pop @_;
    if (blessed($dev)) {
        $dev = $dev->device;
    }

    my @cmd;
    if ($^O =~ /linux/i) {
        @cmd = (
            M6::ArpSponge::Defaults->IP_CMD,
            qw(-4 address show dev), $dev, 'primary'
        );
    }
    else {
        @cmd = (M6::ArpSponge::Defaults->IFCONFIG, $dev);
    }

    read_from_pipe(\@cmd, \(my $stdout), undef);
    $stdout //= '';
    my ($ip_str) = $stdout =~ m{^.*inet \h+ (?: addr: \h*)? ([\d.]+)}mxi;
    return ip2hex($ip_str // '0.0.0.0');
}

1;

__END__

=encoding utf8

=head1 NAME

M6::ArpSponge::App::HostInfo - host IP and MAC information for arpsponge(1)

=head1 SYNOPSIS

 use M6::ArpSponge::App::HostInfo;

 my $info = M6::ArpSponge::App::HostInfo->new(device => $dev);

 $hex_ip     = $info->my_ip()
 $ip_string  = $info->my_ip_s();
 $bool       = $info->is_my_ip($hex_ip);
 $bool       = $info->is_my_ip_s($ip_string);

 $hex_mac    = $sponge->my_mac();
 $mac_string = $sponge->my_mac_s();

 $hex_mac    = $sponge->get_mac($dev_name);

 @hex_ip_list = $sponge->get_ip_all();
 $hex_ip      = $sponge->get_ip($dev_name);

=head1 DESCRIPTION

B<M6::ArpSponge::App::HostInfo> gathers and stores IP and MAC address
information for the local host listening interface device on behalf
of L<B<arpsponge>(1)|arpsponge>
(L<B<M6::ArpSponge::App>(3)|M6::ArpSponge::App>).

=head1 CONSTRUCTORS

=head2 new

  $OBJ = M6::ArpSponge::Sponge->new(device => $DEV_NAME);

Creates a new B<M6::ArpSponge::App::HostInfo> object instance
and returns a reference to it.

The C<device> parameter is required.

=head1 METHODS

=over

=item B<my_ip>, B<my_ip_s>
X<my_ip>X<my_ip_s>

  $HEX_IP = $OBJ->my_ip;
  $IP_STR = $OBJ->my_ip_s;

Returns the sponge's IPv4 address as a lowercase
hexadecimal string or a dotted decimal string, respectively.
The IP address is automatically determined based on the
L<B<device>()|/device>,
see L<B<get_ip>()|/get_ip>.

=item B<my_mac>, B<my_mac_s>
X<my_mac>X<my_mac_s>

Returns the sponge's own MAC address as a hexadecimal
and "canonical" string, resp.
The MAC address is automatically determined based on the
L<B<device>()|/device>,
see L<B<get__mac>()|/get_mac>.

Example:

    $OBJ->my_mac()   eq 'a6b7c8d9e0fa'
    $OBJ->my_mac_s() eq 'a6:b7:c8:d9:e0:fa'

=item B<is_my_ip>, B<is_my_ip_s>
X<is_my_ip>X<is_my_ip_s>

  $BOOL = $OBJ->is_my_ip($HEX_IP);
  $BOOL = $OBJ->is_my_ip_s($IP_STR);

Returns true if the I<$HEX_IP> (I<$IP_STR>) matches
any of the host's IPv4 addresses, false otherwise.

=item B<get_ip>
X<get_ip>

  $HEX_IP = $OBJ->get_ip;
  $HEX_IP = $OBJ->get_ip($DEV);

Queries the system for the primary IPv4 address of the object's
L<B<device>|/device> attribute (or I<$DEV>).
Returns
L<B<IPV4_ADDR_NONE>|M6::ArpSponge::NetPacket/IPV4_ADDR_NONE>
(see 
L<B<M6::ArpSponge::NetPacket>|M6::ArpSponge::NetPacket>)
if the device has no primary IPv4 address.

=item B<get_ip_all>
X<get_ip_all>

  @HEX_IP_LIST = $OBJ->get_all_ip;

Queries the system for all the IPv4 addresses of all interfaces
and returns a list of their hexadecimal representations.
Returns an empty list if there are no IPv4 addresses configured
on the host.

=item B<get_mac>
X<get_mac>

  $HEX_MAC = $OBJ->get_mac;
  $HEX_MAC = $OBJ->get_mac($DEV);

Queries the system for the MAC address of the object's
L<B<device>|/device> attribute (or I<$DEV>).
Returns
L<B<ETH_ADDR_NONE>|M6::ArpSponge::NetPacket/ETH_ADDR_NONE>
(see 
L<B<M6::ArpSponge::NetPacket>|M6::ArpSponge::NetPacket>)
if the device has no MAC address.

=back

=head1 SEE ALSO

L<B<arpsponge>(1)|arpsponge>,
L<B<M6::ArpSponge::App>(3)|M6::ArpSponge::App.3>,
L<B<M6::ArpSponge::NetPacket>(3)|M6::ArpSponge::NetPacket.3>,
L<B<M6::ArpSponge::Util>(3)|M6::ArpSponge::Util.3>.

=head1 AUTHOR

Steven Bakker E<lt>Steven.Bakker@ams-ix.netE<gt>, AMS-IX B.V.; 2025.

=head1 COPYRIGHT AND LICENSE

Copyright E<copy> 2025 AMS-IX B.V.; All rights reserved.

This module is free software; you can redistribute it and/or modify
it under the same terms as Perl itself. See "perldoc perlartistic."

This software is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

=begin MOO-INTERNAL

=head1 MOO INTERNALS

=head2 BUILD

=end MOO-INTERNAL

