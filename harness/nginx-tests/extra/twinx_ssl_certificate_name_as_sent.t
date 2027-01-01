#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP3;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl http_v3 rewrite cryptx/)
	->has(qw/stream stream_ssl stream_return/)->has_daemon('openssl')
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate $ssl_server_name.crt;
    ssl_certificate_key $ssl_server_name.key;

    server {
        listen       127.0.0.1:8443 ssl;
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        return       200 "[$ssl_server_name]";
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    server {
        listen               127.0.0.1:8444 ssl;
        ssl_certificate      $ssl_server_name.crt;
        ssl_certificate_key  $ssl_server_name.key;
        return               "[$ssl_server_name]";
    }
}

EOF

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

my $d = $t->testdir();

my %names = ('a.example' => 'lower', 'A.example' => 'capital',
	'b.example' => 'lower', 'c.example.' => 'dot');

foreach my $name (sort keys %names) {
	system('openssl req -x509 -new '
		. "-config $d/openssl.conf -subj /CN=$names{$name}/ "
		. "-out $d/$name.crt -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create certificate for $name: $!\n";
}

$t->run()->plan(15);

foreach my $case (['http', sub { tls(8443, @_) }],
	['stream', sub { tls(8444, @_) }], ['http3', \&h3])
{
	my ($module, $get) = @$case;

	is($get->('a.example'), 'lower: [a.example]', "$module - lower case");
	is($get->('A.example'), 'capital: [A.example]', "$module - capital");
	is($get->('B.example'), 'none: none', "$module - file in lower case");
	is($get->('c.example.'), 'dot: [c.example.]', "$module - dot at the end");
	is($get->('b.example.'), 'none: none', "$module - file without the dot");
}

sub tls {
	my ($port, $name) = @_;
	my $address = '127.0.0.1:' . port($port);
	my $out = `printf 'GET / HTTP/1.0\\r\\n\\r\\n' | timeout 5 openssl s_client -connect $address -servername $name -ign_eof 2>&1`;
	my ($cn) = $out =~ /^subject=.*?CN ?= ?(\w+)/m;
	my ($body) = $out =~ /(\[[\w.]+\])/;
	return ($cn // 'none') . ': ' . ($body // 'none');
}

sub h3 {
	my ($name) = @_;
	my $s = Test::Nginx::HTTP3->new(8980, sni => $name, probe => 1);
	my $frames = eval { $s->read(all => [{ type => 'CONNECTION_CLOSE' }],
		wait => 0.5) } || [];
	return 'none: none' if grep { $_->{type} eq 'CONNECTION_CLOSE' } @$frames;

	$s = Test::Nginx::HTTP3->new(8980, sni => $name) or return 'none: none';
	my ($cn) = $s->{tlsm}{cert} =~ /\x55\x04\x03..(lower|capital|dot)/s;
	my $sid = $s->new_stream({ host => 'localhost' });
	$frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my $body = join '', map { $_->{data} }
		grep { $_->{type} eq 'DATA' } @$frames;
	return ($cn // 'none') . ': ' . ($body || 'none');
}
