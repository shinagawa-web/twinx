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

my $t = Test::Nginx->new()->has(qw/http http_v2 proxy fastcgi grpc/);

my @modules = qw/proxy fastcgi grpc/;
my @kinds = qw/h1_chunk h1_line h1_large h1_left h1_late
	h2_large h2_long h2_short h2_reset h2_late/;
my %status = (h1_chunk => 400, h1_line => 400, h1_large => 413,
	h2_large => 413, h2_long => 400, h2_short => 400,
	h1_left => 400, h2_reset => 400, h1_late => 408, h2_late => 408);
my @silent = qw/h1_left h1_late h2_reset h2_late/;

my %pass = (
	proxy => 'proxy_pass http://',
	fastcgi => 'fastcgi_pass ',
	grpc => 'grpc_pass grpc://',
);

my ($upstreams, $locations)
	= ("upstream proxy_page {
    server 127.0.0.1:%%PORT_8081%%;
}
", '');

for my $module (@modules) {
	my @ports = $module eq 'fastcgi' ? (8083, 8084) : (8081, 8082);
	for my $kind (@kinds) {
		my $name = "${module}_$kind";
		$upstreams .= "upstream $name {\n" . join('', map {
			"server 127.0.0.1:$_ max_fails=1 fail_timeout=10m;\n"
		} @ports) . "}\n";
		$locations .= "location /$name { $pass{$module}$name; }\n";
	}
}

my $conf = <<'EOF';

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format body '$uri|$status|$upstream_status|';

    access_log off;

    UPSTREAMS

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        http2 on;

        access_log %%TESTDIR%%/body.log body;

        client_max_body_size 10;
        client_body_timeout 1s;

        proxy_http_version 1.1;
        proxy_request_buffering off;
        fastcgi_request_buffering off;

        LOCATIONS

        location /page {
            proxy_pass http://proxy_page;
            error_page 400 413 =200 /answer;
        }

        location /answer {
            proxy_pass http://127.0.0.1:8085;
        }

        location /next {
            return 200 next;
        }
    }

    server {
        listen       127.0.0.1:8081;
        listen       127.0.0.1:8082;
        server_name  localhost;

        http2 on;

        location / {
            proxy_pass http://127.0.0.1:8085;
        }
    }

    server {
        listen       127.0.0.1:8085;
        server_name  localhost;

        location / {
            return 200 whole;
        }
    }
}

EOF

$conf =~ s/UPSTREAMS/$upstreams/;
$conf =~ s/LOCATIONS/$locations/;

$t->write_file_expand('nginx.conf', $conf);

$t->run_daemon(\&fastcgi_daemon, port($_)) for 8083, 8084;
$t->run()->plan(@modules * (@kinds * 2 + @silent) + 4);
$t->waitforsocket('127.0.0.1:' . port($_)) for 8083, 8084;

local $SIG{PIPE} = 'IGNORE';

my $next = "GET /next HTTP/1.1\r\nHost: localhost\r\n\r\n";
my %rest = (
	h1_chunk => "\r\n4;a\n\r\n0\r\n\r\n$next",
	h1_line => "\r\n$next",
	h1_large => "\r\na\r\n0123456789\r\n0\r\n\r\n$next",
);

my @bad;

for my $module (@modules) {
	for my $kind (@kinds) {
		push @bad, start($module, $kind) for 1 .. 2;
	}
}

my @paged = map { page() } 1 .. 2;

select undef, undef, undef, 0.3;

broken($_) for @bad;

$paged[0]->syswrite("
4;a

0

$next");
$paged[1]->syswrite("
a
$next");

for my $s (@paged) {
	my $got = received($s);
	is(join(',', $got =~ m!HTTP/1.1 (\d+|open)!g), 200, 'error page answers');
	unlike($got, qr/keep-alive/, 'error page keeps no connection')
		if $s == $paged[1];
}

my %got;

for my $bad (@bad) {
	push @{$got{"$bad->{module}_$bad->{kind}"}}, answered($bad);
}

for my $module (@modules) {
	for my $kind (@kinds) {
		my $silent = grep { $_ eq $kind } @silent;
		my $want = $silent ? 'none' : $status{$kind};
		my $name = "${module}_$kind";
		is("@{$got{$name}}", "$want $want", "$module $kind answers");
		like(http("POST /$name HTTP/1.1\r\nHost: localhost\r\n"
			. "Connection: close\r\nTransfer-Encoding: chunked\r\n\r\n"
			. "5\r\nwhole\r\n0\r\n\r\n"), qr/ 200 .*whole/s,
			"$module $kind counts no failure");
	}
}

@bad = ();
$t->stop();

my $log = $t->read_file('body.log');

for my $module (@modules) {
	for my $kind (@silent) {
		my @lines = $log =~ m!^/${module}_$kind\|(.*)$!mg;
		is("@lines[0, 1]", "$status{$kind}|-| $status{$kind}|-|",
			"$module $kind in the log");
	}
}

unlike($log, qr!/next!, 'no request taken from a body');

sub page {
	return http("POST /page HTTP/1.1
Host: localhost
"
		. "Transfer-Encoding: chunked

5
first", start => 1);
}

sub start {
	my ($module, $kind) = @_;
	my $bad = { module => $module, kind => $kind };
	my $path = "/${module}_$kind";

	if ($kind =~ /^h1/) {
		$bad->{s} = http("POST $path HTTP/1.1\r\nHost: localhost\r\n"
			. "Transfer-Encoding: chunked\r\n\r\n5\r\nfirst",
			start => 1);
		return $bad;
	}

	my $s = $bad->{s} = Test::Nginx::HTTP2->new();
	$bad->{sid} = $s->new_stream({ body_more => 1, headers => [
		{ name => ':method', value => 'POST' },
		{ name => ':scheme', value => 'http' },
		{ name => ':path', value => $path },
		{ name => ':authority', value => 'localhost' },
		$kind =~ /long|short/
			? { name => 'content-length', value => 8 } : ()] });
	$s->h2_body('first', { body_more => 1 });
	return $bad;
}

sub broken {
	my ($bad) = @_;
	my ($s, $kind) = ($bad->{s}, $bad->{kind});

	$s->syswrite($rest{$kind}) if $rest{$kind};
	close $s if $kind eq 'h1_left';
	$s->h2_body('0123456789', { body_more => 1 }) if $kind eq 'h2_large';
	$s->h2_body('more', { body_more => 1 }) if $kind eq 'h2_long';
	$s->h2_body('') if $kind eq 'h2_short';
	$s->h2_rst($bad->{sid}, 8) if $kind eq 'h2_reset';
}

sub answered {
	my ($bad) = @_;
	my ($s, $kind) = ($bad->{s}, $bad->{kind});

	return 'none' if $kind =~ /left|reset/;

	if ($kind =~ /^h2/) {
		my $frames = $s->read(all => [$kind =~ /late/
			? { type => 'RST_STREAM' }
			: { sid => $bad->{sid}, fin => 1 }], wait => 2);
		my ($head) = grep { $_->{type} eq 'HEADERS' } @$frames;
		return $head ? $head->{headers}{':status'} : 'none';
	}

	my @codes = received($s) =~ m!HTTP/1.1 (\d+|open)!g;
	return @codes ? join(',', @codes) : 'none';
}

sub received {
	my ($s) = @_;
	my $got = '';

	while (IO::Select->new($s)->can_read(1.5)) {
		return $got unless $s->sysread($got, 4096, length $got);
	}
	return "${got}HTTP/1.1 open";
}

sub fastcgi_daemon {
	my ($port) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 64,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);
		while (read($client, my $head, 8) == 8) {
			my (undef, $type, $id, $length, $padding)
				= unpack('CCnnC', $head);
			read($client, my $content, $length + $padding);
			next if $type != 5 || $length;
			my $out = "Status: 200 OK\r\n\r\nwhole";
			print $client pack('CCnnCx', 1, 6, $id, length $out, 0)
				. $out . pack('CCnnCx', 1, 3, $id, 8, 0)
				. pack('NCxxx', 0, 0);
			last;
		}
		close $client;
	}
}
