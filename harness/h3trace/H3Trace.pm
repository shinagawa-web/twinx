package H3Trace;
use strict;
use warnings;
no warnings 'redefine';
use Time::HiRes ();
use Test::Nginx;
use Test::Nginx::HTTP3;

sub mark {
	open(my $f, '>>', '/tmp/h3marks') or return;
	syswrite($f, sprintf("MARK %.3f pid=%d client %s\n", Time::HiRes::time() * 1000, $$, $_[0]));
}

my $initial = \&Test::Nginx::HTTP3::initial;
my $handshake = \&Test::Nginx::HTTP3::handshake;

*Test::Nginx::HTTP3::initial = sub {
	my ($self) = @_;
	mark(sprintf("sends-initial port=%d to=%d dcid=%s", $self->{socket}->sockport(),
		$self->{socket}->peerport(), unpack('H16', $self->{dcid})));
	return $initial->(@_);
};

*Test::Nginx::HTTP3::handshake = sub {
	my ($self) = @_;
	my $port = $self->{socket}->sockport();
	my $ok = $handshake->(@_);
	mark("handshake port=$port " . ($ok ? 'ok' : 'LOST'));
	return $ok;
};

1;
