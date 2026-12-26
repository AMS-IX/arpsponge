package M6::ArpSponge::Asctl::Arg::Log_Level;

use 5.014;
use warnings;

use Moo;

extends 'Term::CLI::Argument';

use Term::CLI::Util qw( find_text_matches );
use M6::ArpSponge::Log qw( LOG_LEVEL_NAMES is_valid_log_level );

my @Names = sort (LOG_LEVEL_NAMES());

use namespace::clean;

around complete => sub {
    my ($orig, $self, $text, $state) = @_;

    my ($head, $partial) = $text =~ m{^(.*,)?(.*)};
    $head //= '';

    #say "NAMES: @Names";
    return map { $head.$_ } find_text_matches( $partial, \@Names );
};

sub translate {
    my ($self, $text, $state) = @_;

    #::DEBUG "translate: ", join(" ", map { "<$_>" } @_), "\n";

    my $err;
    my $level = is_valid_log_level($text, -err => \$err);

    if (!defined $level) {
        return $self->set_error($err);
    }

    return $level;
}

sub validate {
    my ($self, $text, $state) = @_;

    #::DEBUG "validate: ", join(" ", map { "<$_>" } @_), "\n";

    my $level = $self->translate($text, $state);
    return if !defined $level;
    return $text;
}

1;
