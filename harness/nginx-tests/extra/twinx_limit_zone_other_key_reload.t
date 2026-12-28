#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::Stream qw/ stream /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http limit_req limit_conn rewrite stream stream_limit_conn/)
	->has(qw/stream_return/)->plan(11);

my $n = 0;
my %same = (req => '$uri', conn => '$uri', stream => '$remote_addr',
	size => '1m');

configure($t, %same, text => 'first');
$t->run();

reload($t, %same, text => 'same');
like(answer('same'), qr/same$/, 'same keys');

my %said = (req => 'limit_req', conn => 'limit_conn_zone',
	stream => 'limit_conn_zone');

for my $zone (qw/req conn stream/) {
	my $log = reload($t, %same, $zone => '$server_port', text => 'refused');
	my $name = $zone eq 'stream' ? 's' : substr($zone, 0, 1);

	my $line = qq!$said{$zone} "$name" uses the "\$server_port" key !
		. qq!while previously it used the "$same{$zone}" key!;

	like(emerg($t, $log), qr/\[emerg\] .*: \Q$line\E$/m, "$zone other key");
	like(http_get('/'), qr/same$/, "$zone old configuration");
	is(stream('127.0.0.1:' . port(8081))->read(), 'same',
		"$zone old stream configuration");
}

reload($t, map({ $_ => '$server_port' } qw/req conn stream/), size => '2m',
	text => 'other size');
like(answer('other size'), qr/other size$/, 'other keys and size');

sub emerg {
	my ($t, $log) = @_;
	my $said = '';
	for (1 .. 50) {
		$said = -e "$t->{_testdir}/$log" ? $t->read_file($log) : '';
		last if $said =~ /\[emerg\]/;
		select undef, undef, undef, 0.1;
	}
	return $said;
}

sub answer {
	my ($text) = @_;
	my $r = '';
	for (1 .. 50) {
		$r = http_get('/') || '';
		last if $r =~ /$text$/;
		select undef, undef, undef, 0.1;
	}
	return $r;
}

sub reload {
	my ($t, %conf) = @_;
	my $log = configure($t, %conf);
	kill 'HUP', $t->read_file('nginx.pid') =~ /(\d+)/;
	return $log;
}

sub configure {
	my ($t, %c) = @_;
	my $log = 'zone' . $n++ . '.log';

	$t->write_file_expand('nginx.conf', <<"EOF");

%%TEST_GLOBALS%%

daemon off;

error_log %%TESTDIR%%/$log emerg;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    limit_req_zone $c{req} zone=r:$c{size} rate=100r/s;
    limit_conn_zone $c{conn} zone=c:$c{size};

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        return 200 "$c{text}";
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    limit_conn_zone $c{stream} zone=s:$c{size};

    server {
        listen  127.0.0.1:8081;
        return  "$c{text}";
    }
}

EOF

	return $log;
}
