#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/stream stream_return/)->plan(12);

my $d = $t->testdir();

$t->write_file_expand('names.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    server { listen 127.0.0.1:8080; return a; }
    server { listen 127.0.0.1:8080; return b; }
    server { listen 127.0.0.1:8081; server_name a.example.com; return c; }
    server { listen 127.0.0.1:8081; server_name A.example.com b; return d; }
    server { listen 127.0.0.1:8082; return e; }
    server { listen 127.0.0.1:8082 udp; return f; }
    server { listen 127.0.0.1:8083; server_name ~^a; return g; }
    server { listen 127.0.0.1:8083; server_name ~^a; return h; }
}

END

my $limited = <<'END';

%%TEST_GLOBALS%%

error_log %%TESTDIR%%/limited.log warn;
%%RLIMIT%%
daemon off;

events {
    worker_connections %%CONNECTIONS%%;
}

END

for (['over', '', 2048], ['lower', 'worker_rlimit_nofile 1000;', 2048],
	['raised', 'worker_rlimit_nofile 4096;', 2048], ['under', '', 1024])
{
	my ($name, $rlimit, $connections) = @$_;
	my $conf = $limited;
	$conf =~ s/%%RLIMIT%%/$rlimit/;
	$conf =~ s/%%CONNECTIONS%%/$connections/;
	$t->write_file_expand("$name.conf", $conf);
}

$t->write_file_expand('quiet.conf', <<'END');

pid %%TESTDIR%%/quiet.pid;
error_log %%TESTDIR%%/quiet.log error;
daemon off;

events {
    worker_connections 2048;
}

END

sub tested {
	my ($dir, $name, $files) = @_;
	my $code = system("ulimit -n $files && $Test::Nginx::NGINX -p $dir/ "
		. "-c $name.conf -e $name-e.log -t >$dir/$name.out 2>&1");
	open my $fh, '<', "$dir/$name.out" or return ($code, '', []);
	local $/;
	my $out = <$fh>;
	close $fh;
	$out =~ s/\Q$dir\E\///g;
	my @warned = $out =~ /\[warn\] (?:\d+#\d+: )?(.*)$/mg;
	return ($code, $out, \@warned);
}

my ($code, $out, $warned) = tested($d, 'names', 4096);
is($code, 0, 'stream conflicting names do not refuse the configuration');
is(join("\n", @$warned), join("\n",
	'conflicting server name "" on 127.0.0.1:8080, ignored',
	'conflicting server name "a.example.com" on 127.0.0.1:8081, ignored'),
	'stream conflicting server names');

($code, $out, $warned) = tested($d, 'over', 1024);
is($code, 0, 'worker_connections over the limit do not refuse');
is(join("\n", @$warned),
	'2048 worker_connections exceed open file resource limit: 1024',
	'worker_connections over the open file limit');
like($out, qr/syntax is ok\n[^\n]*\[warn\] 2048 [^\n]*\n[^\n]*test is successful/,
	'warned between syntax is ok and test is successful');

($code, $out, $warned) = tested($d, 'lower', 1024);
is(join("\n", @$warned),
	'2048 worker_connections exceed open file resource limit: 1000',
	'worker_rlimit_nofile below worker_connections');

($code, $out, $warned) = tested($d, 'raised', 1024);
is($code, 0, 'worker_rlimit_nofile above worker_connections does not refuse');
is(join("\n", @$warned), '', 'worker_rlimit_nofile above worker_connections');

($code, $out, $warned) = tested($d, 'under', 1024);
is($code, 0, 'worker_connections within the limit do not refuse');
is(join("\n", @$warned), '', 'worker_connections within the limit');

($code, $out, $warned) = tested($d, 'quiet', 1024);
is($code, 0, 'error_log at error does not refuse');
is(join("\n", @$warned), '', 'error_log at error hides the warning');
