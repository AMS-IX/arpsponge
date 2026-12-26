#!/usr/bin/perl
#
# Copyright (c) AMS-IX B.V. - All rights reserved.
#
# See the "Copying" file that came with this package
# to see the licensing terms.
#
# Boilerplate Makefile.PL
#
# Fill in and modify where necessary.
#

use 5.014;
use warnings;
use ExtUtils::MakeMaker;

## List of executables to install.
## Only list the distributable stuff.
my @sbin_scripts = qw( 
    arpsponge
    arpsponge_defaults
    asctl
    aslogtail
);

my @exe_files = map { "sbin/$_" } @sbin_scripts;

WriteMakefile(
    NAME          => 'M6::ArpSponge',
    VERSION_FROM  => 'lib/M6/ArpSponge.pm',
    ABSTRACT_FROM => 'lib/M6/ArpSponge.pm',
    AUTHOR        => [
        q{Steven Bakker <Steven.Bakker@ams-ix.net>},
    ],

    MAN1PODS  => {
        'lib/M6/ArpSponge/App/Doc/arpsponge.pod' => 'blib/man1/newsponge.1',
        (map { ("sbin/$_" => "blib/man1/$_.1") } @sbin_scripts),
    },

    MIN_PERL_VERSION  => '5.024',
    PREREQ_FATAL      => 1,
    PREREQ_PM         => {
        'Carp'                        => '1.3301',
        'Config'                      => '5.020002',
        'Data::Dumper'                => '2.151_01',
        'Exporter'                    => '5.71',
        'File::Path'                  => '2.09',
        'FindBin'                     => '1.51',
        'Getopt::Long'                => '2.42',
        'IO::Select'                  => '1.22',
        'IO::Socket'                  => '1.38',
        'IO::Socket::UNIX'            => '1.26',
        'IPC::Run'                    => '0.92',
        'JSON::PP'                    => '2.27300',
        'List::Util'                  => '1.41',
        'Moo'                         => '1.006001',
        'Net::Pcap'                   => '0.17',
        'NetAddr::IP'                 => '4.075',
        'POSIX'                       => '1.38_03',
        'Pod::Text::Termcap'          => '2.08',
        'Pod::Usage'                  => '1.63',
        'Scalar::Util'                => '1.41',
        'Socket'                      => '2.029',
        'Sys::Syslog'                 => '0.33',
        'Term::CLI'                   => '0.057001',
        'Term::CLI::Argument'         => '0.057001',
        'Term::CLI::Argument::String' => '0.057001',
        'Term::CLI::L10N'             => '0.057001',
        'Term::CLI::Util'             => '0.057001',
        'Term::ReadKey'               => '2.32',
        'Term::ReadLine'              => '1.14',
        'Time::HiRes'                 => '1.9726',
        'Types::Standard'             => '1.000005',
        'YAML::PP'                    => '0.026',
        #'autovivication'              => '0.18',
        'base'                        => '2.22',
        'constant'                    => '1.31',
        'feature'                     => '1.36_01',
        'namespace::clean'            => '0.25',
        'parent'                      => '0.228',
        'strict'                      => '1.08',
        'version'                     => '0.9909',
        'warnings'                    => '1.23',
    },

    BUILD_REQUIRES      => {
        'Test::Compile' => 'v1.2.0',
        'Test::More'    => '1.001008',
        'Test2::V0'     => '0.000139',
        'strict'        => '1.08',
        'warnings'      => '1.23',
    },

    INSTALLSCRIPT     => '$(PREFIX)/sbin',
    INSTALLSITESCRIPT => '$(PREFIX)/sbin',
    EXE_FILES         => \@exe_files,
    PMLIBDIRS         => [ 'lib' ],

    dist              => { COMPRESS => 'gzip -9f', SUFFIX => 'gz' },
);
