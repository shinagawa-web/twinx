#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: the trap of "if" in a
# location. An "if" makes an implicit nested location, and when it matches the
# request is served by the "if"'s own configuration. The try_files module has
# no merge, so the location's try_files is not run then, unless the "if" ends
# the request with "return" or moves it on with "rewrite ... last".
# On nginx each case sends a request whose "if" matches and checks the status:
# 404 when try_files is skipped, the fallback's 200 when it is run. On twinx
# each case runs "twinx check" and checks that it warns exactly when the trap
# happens.
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite/)->plan(12);

my $twinx = $Test::Nginx::NGINX =~ m!(^|/)twinx$!;

# no server starts on twinx, so leave the error log the checks at exit read
$t->write_file('error.log', '') if $twinx;

###############################################################################

# each: a name, whether it falls into the trap, the server block's contents, a
# request, and the status nginx gives; /fb answers 200, and no file exists

my $fb = 'location = /fb { return 200 fb; }';

my @cases = (
	'if with set', 1, <<"END", '/x?i=1', 404,
        location / { try_files \$uri /fb; if (\$arg_i) { set \$a 1; } }
END
	'if with add_header', 1, <<"END", '/x?i=1', 404,
        location / { try_files \$uri /fb; if (\$arg_i) { add_header X-A a; } }
END
	'if before try_files', 1, <<"END", '/x?i=1', 404,
        location / { if (\$arg_i) { set \$a 1; } try_files \$uri /fb; }
END
	'if with rewrite break', 1, <<"END", '/x?i=1', 404,
        location / { try_files \$uri /fb; if (\$arg_i) { rewrite ^ /y break; } }
END
	'if with rewrite that does not match', 1, <<"END", '/x?i=1', 404,
        location / { try_files \$uri /fb; if (\$arg_i) { rewrite ^/z /fb; } }
END
	'nested location', 1, <<"END", '/n/x?i=1', 404,
        location /n/ { location /n/x { try_files \$uri /fb; if (\$arg_i) { expires 1h; } } }
END

	'if with return', 0, <<"END", '/x?i=1', 403,
        location / { try_files \$uri /fb; if (\$arg_i) { return 403; } }
END
	'if with rewrite last', 0, <<"END", '/x?i=1', 200,
        location / { try_files \$uri /y; if (\$arg_i) { rewrite ^ /fb last; } }
END
	'if with rewrite redirect', 0, <<"END", '/x?i=1', 302,
        location / { try_files \$uri /fb; if (\$arg_i) { rewrite ^ /fb redirect; } }
END
	'no if', 0, <<"END", '/x?i=1', 200,
        location / { try_files \$uri /fb; }
END
	'if in another location', 0, <<"END", '/x?i=1', 200,
        location / { try_files \$uri /fb; }
        location /o/ { if (\$arg_i) { set \$a 1; } }
END
	'if in server', 0, <<"END", '/x?i=1', 200,
        if (\$arg_i) { set \$a 1; }
        location / { try_files \$uri /fb; }
END
);

my ($right, $total) = (0, 0);
my ($warned, $trapped, $quiet, $clean) = (0, 0, 0, 0);

while (my ($name, $trap, $conf, $uri, $nginx) = splice @cases, 0, 5) {
	my $what = ($trap ? 'trap, ' : 'no trap, ') . $name;
	$total++;
	if ($twinx) {
		my $warns = check($t, $conf) ? 1 : 0;
		$trap ? $trapped++ : $clean++;
		$warned++ if $trap && $warns;
		$quiet++ if !$trap && !$warns;
		is($warns ? 'warns' : 'quiet', $trap ? 'warns' : 'quiet', $what);
		next;
	}
	start($t, $conf);
	$right++ if is(status($uri), $nginx, $what);
}

if ($twinx) {
	note("warns on $warned of $trapped in the trap, "
		. "quiet on $quiet of $clean not in it");
} else {
	note("$right of $total as expected");
}

###############################################################################

sub conf {
	my ($conf) = @_;
	return <<'END' . $conf . "        $fb\n    }\n}\n";

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

END
}

sub start {
	my ($t, $conf) = @_;

	$t->stop();
	$t->write_file_expand('nginx.conf', conf($conf));
	eval { $t->run(); };
}

# whether "twinx check" warns that an "if" skips the location's try_files

sub check {
	my ($t, $conf) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('nginx.conf', conf($conf));
	my $out = `cd $d && $Test::Nginx::NGINX check $d/nginx.conf 2>&1`;
	return $out =~ /^warning: "try_files" of .* is not run when the "if" matches/m;
}

sub status {
	my ($uri) = @_;
	my $r = http_get($uri);
	return undef unless defined $r && $r =~ m!^HTTP/1\.\d (\d{3})!;
	return $1;
}

###############################################################################
