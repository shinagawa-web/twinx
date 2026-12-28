#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_end /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl rewrite socket_ssl/)
	->has_daemon('openssl')->plan(4);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;
worker_processes 4;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate localhost.crt;
    ssl_certificate_key localhost.key;

    server {
        listen       127.0.0.1:8443 ssl reuseport;
        server_name  localhost;

        ssl_early_data on;

        return 200 "$pid $ssl_session_reused $ssl_protocol\n";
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

system('openssl req -x509 -new '
	. "-config $d/openssl.conf -subj /CN=localhost/ "
	. "-out $d/localhost.crt -keyout $d/localhost.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate for localhost: $!\n";

$t->run();

for my $version (qw/ TLSv1_3 TLSv1_2 /) {
	my ($other, $reused) = resumed($version);
	cmp_ok($other, '>', 0, "$version, another worker answered");
	is($reused, $other, "$version, reused at every other worker");
}

sub resumed {
	my ($version) = @_;
	my ($other, $reused) = (0, 0);

	for (1 .. 20) {
		my $s = http_get('/', PeerAddr => '127.0.0.1:' . port(8443),
			start => 1, SSL => 1, SSL_version => $version,
			SSL_session_cache_size => 100);
		my ($maker) = http_end($s) =~ /^(\d+) \. TLSv1/m or next;
		my $r = http_get('/', PeerAddr => '127.0.0.1:' . port(8443),
			SSL => 1, SSL_reuse_ctx => $s) // '';
		my ($pid, $was) = $r =~ /^(\d+) (\S) TLSv1/m or next;
		next if $pid == $maker;
		$other++;
		$reused++ if $was eq 'r';
	}

	return ($other, $reused);
}
