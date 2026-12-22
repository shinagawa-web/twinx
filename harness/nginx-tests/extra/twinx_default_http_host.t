#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my @modules = qw/fastcgi uwsgi scgi/;

my $t = Test::Nginx->new()->has(qw/http rewrite cache/, @modules)
	->plan(20 * @modules);

my ($zones, $locations, $n) = ('', '', 0);

for my $m (@modules) {
	my $pass = "${m}_pass 127.0.0.1:" . (8081 + $n++) . ';';

	$zones .= "    ${m}_cache_path %%TESTDIR%%/$m keys_zone=$m:1m;\n";

	$locations .= <<EOF;
        location /$m/plain {
            $pass
            ${m}_param FIRST 1;
            ${m}_param LAST 2;
        }

        location /$m/off {
            $pass
            ${m}_pass_request_headers off;
        }

        location /$m/set {
            $pass
            ${m}_param HTTP_HOST own;
        }

        location /$m/set_off {
            $pass
            ${m}_param HTTP_HOST own;
            ${m}_pass_request_headers off;
        }

        location /$m/set_empty {
            $pass
            ${m}_param HTTP_HOST "";
        }

        location /$m/set_variable {
            $pass
            ${m}_param HTTP_HOST \$arg_none;
        }

        location /$m/set_http_case {
            $pass
            ${m}_param HTTP_Host own;
        }

        location /$m/set_case {
            $pass
            ${m}_param Http_Host own;
        }

        location /$m/set_not_empty {
            $pass
            ${m}_param HTTP_HOST "" if_not_empty;
        }

        location /$m/cache {
            $pass
            ${m}_cache $m;
            ${m}_cache_key \$request_uri;
        }

EOF
}

$t->write_file_expand('nginx.conf', <<"EOF");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

$zones
    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

$locations
    }

    server {
        listen       127.0.0.1:8084;
        server_name  "";

$locations
    }
}

EOF

$n = 0;
for my $m (@modules) {
	my $port = port(8081 + $n++);
	$t->run_daemon(\&daemon, $m, $port);
	$t->waitforsocket("127.0.0.1:$port");
}
$t->run();

for my $m (@modules) {
	is(host($m, 'plain', 'Host: example.com'), 'example.com', "$m host");
	is(host($m, 'plain', 'Host: example.com:1234'), 'example.com:1234',
		"$m host with a port");
	is(host($m, 'plain', 'Host: EXAMPLE.Com'), 'example.com',
		"$m host with capitals");
	is(host($m, 'plain', 'Host: EXAMPLE.Com:1234'), 'example.com:1234',
		"$m host with capitals and a port");
	is(host($m, 'plain'), 'localhost', "$m no host");
	is(host($m, 'plain', undef, port(8084)), 'none',
		"$m no host and no server name");
	is(url($m, 'http://URL.example.com'), 'url.example.com',
		"$m full url");
	is(url($m, 'http://URL.example.com:1234'), 'url.example.com:1234',
		"$m full url with a port");

	is(host($m, 'off', 'Host: EXAMPLE.Com:1234'), 'example.com:1234',
		"$m pass request headers off");
	is(host($m, 'off'), 'localhost',
		"$m pass request headers off, no host");

	is(host($m, 'set', 'Host: example.com'), 'own', "$m own param");
	is(host($m, 'set_off', 'Host: example.com'), 'own',
		"$m own param, pass request headers off");
	is(host($m, 'set_empty', 'Host: example.com'), 'none',
		"$m own empty param");
	is(host($m, 'set_variable', 'Host: example.com'), '',
		"$m own param with an empty variable");
	like(ask($m, 'set_http_case', 'Host: example.com'),
		qr/^params:;(CONTENT_LENGTH=0;)?HTTP_Host=own;$/m, "$m own param HTTP_Host");
	like(ask($m, 'set_case', 'Host: example.com'),
		qr/^params:;(CONTENT_LENGTH=0;)?Http_Host=own;HTTP_HOST=example.com;$/m,
		"$m own param Http_Host");
	is(host($m, 'set_not_empty', 'Host: example.com'), 'none',
		"$m own param if not empty");

	is(host($m, 'cache', 'Host: EXAMPLE.Com:1234'), 'example.com:1234',
		"$m cache");

	like(ask($m, 'plain', "X-Foo: bar\nHost: example.com"),
		qr/FIRST=1;LAST=2;HTTP_HOST=example.com;HTTP_X_FOO=bar;$/m,
		"$m order");
	like(ask($m, 'off', 'X-Foo: bar'), qr/^(?!.*HTTP_X_FOO).*HTTP_HOST/m,
		"$m only the host");
}

sub ask {
	my ($m, $location, $headers, $port) = @_;
	$headers = defined $headers ? "$headers\n" : '';
	return http(<<EOF, socket => client($port));
GET /$m/$location HTTP/1.0
$headers
EOF
}

sub host {
	return find(ask(@_));
}

sub url {
	my ($m, $url) = @_;
	return find(http(<<EOF));
GET $url/$m/plain HTTP/1.1
Host: other.example.com:5678
Connection: close

EOF
}

sub client {
	my ($port) = @_;
	my $s = IO::Socket::INET->new('127.0.0.1:' . ($port // port(8080)))
		or die "Can't connect to nginx: $!\n";
	return $s;
}

sub find {
	my ($r) = @_;
	return 'no answer' unless $r =~ /^params:(.*)$/m;
	my @hosts = $1 =~ /(?<![^;])HTTP_HOST=([^;]*)/g;
	return @hosts ? join('|', @hosts) : 'none';
}

sub daemon {
	my ($m, $port) = @_;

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
		my @p = $m eq 'fastcgi' ? fastcgi($client)
			: $m eq 'uwsgi' ? uwsgi($client) : scgi($client);

		my $body = 'params:;';
		while (my ($name, $value) = splice(@p, 0, 2)) {
			$body .= "$name=" . ($value // '') . ';';
		}

		my $out = ($m eq 'uwsgi' ? 'HTTP/1.0' : 'Status:')
			. " 200 OK\r\nContent-Type: text/plain\r\n\r\n$body\n";

		$out = pack('CCnnCx', 1, 6, 1, length $out, 0) . $out
			. pack('CCnnCx', 1, 3, 1, 8, 0) . pack('NCx3', 0, 0)
			if $m eq 'fastcgi';

		print $client $out;
		close $client;
	}
}

sub fastcgi {
	my ($client) = @_;
	my ($s, @p) = ('');

	while (defined(my $h = readn($client, 8))) {
		my (undef, $type, undef, $len, $pad) = unpack('CCnnC', $h);
		my $rec = readn($client, $len + $pad);
		last unless defined $rec;
		$s .= substr($rec, 0, $len) if $type == 4;
		last if $type == 5 && $len == 0;
	}

	while (length $s) {
		my @len;
		for (1, 2) {
			my $long = unpack('C', $s) & 0x80;
			push @len, unpack($long ? 'N' : 'C', $s) & 0x7fffffff;
			substr($s, 0, $long ? 4 : 1, '');
		}
		push @p, substr($s, 0, $_, '') for @len;
	}

	return @p;
}

sub uwsgi {
	my ($client) = @_;
	my $h = readn($client, 4);
	return unless defined $h;
	my (undef, $size) = unpack('Cv', $h);
	return unpack('(v/a)*', readn($client, $size) // '');
}

sub scgi {
	my ($client) = @_;
	my $size = '';
	while (defined(my $c = readn($client, 1))) {
		last if $c eq ':';
		$size .= $c;
	}
	return unless $size;
	my @p = split /\0/, readn($client, $size) // '', -1;
	pop @p;
	readn($client, 1);
	return @p;
}

sub readn {
	my ($s, $n) = @_;
	my $buf = '';
	while (length $buf < $n) {
		my $got = $s->sysread($buf, $n - length $buf, length $buf);
		return undef unless $got;
	}
	return $buf;
}
