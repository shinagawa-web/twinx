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

my %backends = (
	fastcgi => [8081, \&read_fastcgi],
	scgi => [8082, \&read_scgi],
	uwsgi => [8083, \&read_uwsgi],
);

my $t = Test::Nginx->new()->has(qw/http cache fastcgi scgi uwsgi/)->plan(6);

my ($caches, $locations) = ('', '');

for my $p (sort keys %backends) {
	my $params = <<EOF;
            ${p}_pass 127.0.0.1:$backends{$p}[0];
            ${p}_param HTTP_HOST "";
            ${p}_param HTTP_RANGE "";
            ${p}_param HTTP_WRITTEN "";
            ${p}_param HTTP_WRITTEN_SKIP "" if_not_empty;
            ${p}_param HTTP_VAR \$arg_none;
            ${p}_param HTTP_VAR_SKIP \$arg_none if_not_empty;
            ${p}_param HTTP_SET set;
            ${p}_param HTTP_ "";
            ${p}_param PLAIN "";
EOF

	$caches .= "    ${p}_cache_path %%TESTDIR%%/$p keys_zone=$p:1m;\n";
	$locations .= <<EOF;
        location /$p {
$params        }

        location /cache/$p {
$params            ${p}_cache $p;
            ${p}_cache_key \$uri;
        }

EOF
}

$t->write_file_expand('nginx.conf', <<EOF);

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

$caches
    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

$locations    }
}

EOF

for my $p (sort keys %backends) {
	$t->run_daemon(\&daemon, port($backends{$p}[0]), $backends{$p}[1]);
}

$t->run();

$t->waitforsocket('127.0.0.1:' . port($_->[0])) for values %backends;

my $sent = 'HTTP_=[] HTTP_IF_NONE_MATCH=[client] HTTP_SET=[set] HTTP_VAR=[] '
	. 'PLAIN=[]';
(my $cached = $sent) =~ s/HTTP_IF_NONE_MATCH=\S+ //;

for my $p (sort keys %backends) {
	is(params("/$p"), $sent, "$p empty params");
	is(params("/cache/$p"), $cached, "$p empty params with cache");
}

sub params {
	my ($uri) = @_;
	my $r = http(<<EOF);
GET $uri HTTP/1.0
Host: localhost
Range: bytes=0-1
If-None-Match: client
Written: client
Written-Skip: client
Var: client
Var-Skip: client
Set: client

EOF
	return $r =~ /\x0d\x0a\x0d\x0a(.*)/s ? $1 : $r;
}

sub daemon {
	my ($port, $read) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		my ($wrap, @p) = $read->($client);
		next unless $wrap;

		my @out;
		while (my ($n, $v) = splice(@p, 0, 2)) {
			push @out, "$n=[$v]" if $n =~ /^(HTTP_|PLAIN$)/;
		}
		print $client $wrap->(join ' ', sort @out);
		close $client;
	}
}

sub read_fastcgi {
	my ($s) = @_;
	my $params = '';
	while (1) {
		my $h = readn($s, 8);
		return unless defined $h;
		my (undef, $type, undef, $len, $pad) = unpack('CCnnC', $h);
		my $data = readn($s, $len + $pad);
		return unless defined $data;
		$params .= substr($data, 0, $len) if $type == 4;
		last if $type == 5 && $len == 0;
	}

	my @p;
	while (length $params) {
		my ($n, $v) = unpack('CC', substr($params, 0, 2, ''));
		push @p, substr($params, 0, $n, ''), substr($params, 0, $v, '');
	}

	return (sub {
		my $out = "Status: 200 OK\r\n\r\n$_[0]";
		return pack('CCnnCx', 1, 6, 1, length $out, 0) . $out
			. pack('CCnnCx', 1, 3, 1, 8, 0) . pack('NCx3', 0, 0);
	}, @p);
}

sub read_scgi {
	my ($s) = @_;
	my $len = '';
	while (1) {
		my $c = readn($s, 1);
		return unless defined $c;
		last if $c eq ':';
		$len .= $c;
	}
	my $params = readn($s, $len + 1);
	return unless defined $params;
	my @p = split /\0/, substr($params, 0, $len - 1), -1;
	return (sub { "Status: 200 OK\r\n\r\n$_[0]" }, @p);
}

sub read_uwsgi {
	my ($s) = @_;
	my $h = readn($s, 4);
	return unless defined $h;
	my $params = readn($s, unpack('xv', $h));
	return unless defined $params;
	my @p;
	while (length $params) {
		push @p, substr($params, 0, unpack('v', substr($params, 0, 2, '')), '');
	}
	return (sub { "HTTP/1.0 200 OK\r\n\r\n$_[0]" }, @p);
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
