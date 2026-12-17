#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v2 proxy/)->plan(2);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        http2 on;

        location / {
            return 200 "SEE-THIS";
        }

        location /held {
            proxy_pass http://127.0.0.1:8081;
        }
    }
}

EOF

$t->run();

for my $n (2000, 5000) {
	is(refused($n), 'RST_STREAM 7 x129 GOAWAY 0 515 closed',
		"$n refused streams in one batch");
}

sub held {
	my $s = Test::Nginx::HTTP2->new();

	$s->start_chain();
	$s->new_stream({ method => 'POST', path => '/held', body_more => 1 })
		for 1 .. 128;
	$s->send_chain();

	$s->read(all => [{ type => 'SETTINGS' }], wait => 1);
	return $s;
}

sub send_refused {
	my ($s, $n, $dep) = @_;
	my $sid = $s->{last_stream};

	$s->start_chain();

	for (1 .. $n) {
		my $on = $dep && $dep == 2 ? 1 : $sid;
		$s->new_stream($dep ? { dep => $on | 1 << 31 } : {});
		$sid += 2;
	}

	$s->send_chain();
}

sub refused {
	my ($n, $dep, $first) = @_;
	my $s = held();

	unless ($first) {
		send_refused($s, $n, $dep);
		return all($s);
	}

	send_refused($s, $first, $dep);
	my $got = all($s);
	send_refused($s, $n - $first, $dep);
	return $got =~ s/ open$//r . ' ' . all($s);
}

sub all {
	my ($s, @wait) = @_;
	my @got;
	my $resets = 0;

	$s->h2_ping('SEE-THIS');
	my $frames = $s->read(all => [{ type => 'PING' }, @wait], wait => 3);

	if (grep { $_->{type} eq 'GOAWAY' } @$frames) {
		while (my @more = @{$s->read(wait => 3)}) {
			push @$frames, @more;
		}
	}

	for (@$frames) {
		my $type = $_->{type};

		if ($type eq 'RST_STREAM' && $_->{code} == 7) {
			$resets++;
			next;
		}

		push @got, "RST_STREAM 7 x$resets" if $resets;
		$resets = 0;

		push @got, "HEADERS $_->{headers}{':status'}"
			if $type eq 'HEADERS';
		push @got, "RST_STREAM $_->{code}" if $type eq 'RST_STREAM';
		push @got, "GOAWAY $_->{code} $_->{last_sid}"
			if $type eq 'GOAWAY';
		push @got, 'end' if $type =~ /^(?:HEADERS|DATA)$/
			&& $_->{flags} & 1;
	}

	push @got, "RST_STREAM 7 x$resets" if $resets;
	push @got, IO::Select->new($s->{socket})->can_read(0)
		? 'closed' : 'open';

	return join ' ', @got;
}
