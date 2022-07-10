>>> 09-20:17:35 Run #1: build -j2 check

commit 2d795237cc301afc8f54f849ac765b6ab825f391
Author: Ashod Nakashian <ashod.nakashian@collabora.co.uk>

    wsd: test: killpoco for UnitTyping
Making check in .
make[1]: Entering directory '/home/ash/prj/lo/online'
Cleaning up...

Logging at trace level to file: /tmp/coolwsd.log
mkdir -p /home/ash/prj/lo/online/jails
sudo /bin/setcap cap_fowner,cap_chown,cap_mknod,cap_sys_chroot=ep coolforkit && sudo /bin/setcap cap_sys_admin=ep coolmount
make[1]: Leaving directory '/home/ash/prj/lo/online'
Making check in browser
make[1]: Entering directory '/home/ash/prj/lo/online/browser'
make  check-am
make[2]: Entering directory '/home/ash/prj/lo/online/browser'
build cool completed
make  check-local
make[3]: Entering directory '/home/ash/prj/lo/online/browser'
Running mocha tests...
Mocha tests finished successfully. Results in /home/ash/prj/lo/online/browser/mocha.log
make[3]: Leaving directory '/home/ash/prj/lo/online/browser'
make[2]: Leaving directory '/home/ash/prj/lo/online/browser'
make[1]: Leaving directory '/home/ash/prj/lo/online/browser'
Making check in test
make[1]: Entering directory '/home/ash/prj/lo/online/test'

Running build-time unit tests.  For more thorough testing, please run 'make check'.
Test output is in /home/ash/prj/lo/online/test/test.log and is displayed on failure.

Done test all-local
Cleaning up...

Logging at trace level to file: /tmp/coolwsd.log
make  fakesockettest
make[2]: Entering directory '/home/ash/prj/lo/online/test'
make[2]: 'fakesockettest' is up to date.
make[2]: Leaving directory '/home/ash/prj/lo/online/test'
make  check-TESTS check-local
make[2]: Entering directory '/home/ash/prj/lo/online/test'
Cleaning up...
make[3]: Entering directory '/home/ash/prj/lo/online/test'

Running unit-wopi-async-slow | unit-wopi-async-slow.log | unit-wopi-async-slow.trs ../test/run_unit.sh --test-name unit-wopi-async-slow.la --log-file unit-wopi-async-slow.log --trs-file unit-wopi-async-slow.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-async-slow.la

Logging at trace level to file: /tmp/coolwsd.log
FakeSocketTest::testBasic. : OK

Done test check-local

Running unit-tiletest | unit-tiletest.log | unit-tiletest.trs ../test/run_unit.sh --test-name unit-tiletest.la --log-file unit-tiletest.log --trs-file unit-tiletest.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-tiletest.la
Test unit-wopi-async-slow passed. Finished in 6s.

Running unit-each-view | unit-each-view.log | unit-each-view.trs ../test/run_unit.sh --test-name unit-each-view.la --log-file unit-each-view.log --trs-file unit-each-view.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-each-view.la
Test unit-each-view passed. Finished in 9s.

Running unit-httpws | unit-httpws.log | unit-httpws.trs ../test/run_unit.sh --test-name unit-httpws.la --log-file unit-httpws.log --trs-file unit-httpws.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-httpws.la
Test unit-httpws passed. Finished in 31s.

Running unit-insert-delete | unit-insert-delete.log | unit-insert-delete.trs ../test/run_unit.sh --test-name unit-insert-delete.la --log-file unit-insert-delete.log --trs-file unit-insert-delete.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-insert-delete.la
Test unit-tiletest passed. Finished in 56s.

Running unit-uno-command | unit-uno-command.log | unit-uno-command.trs ../test/run_unit.sh --test-name unit-uno-command.la --log-file unit-uno-command.log --trs-file unit-uno-command.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-uno-command.la
Test unit-uno-command passed. Finished in 8s.

Running unit-wopi-fail-upload | unit-wopi-fail-upload.log | unit-wopi-fail-upload.trs ../test/run_unit.sh --test-name unit-wopi-fail-upload.la --log-file unit-wopi-fail-upload.log --trs-file unit-wopi-fail-upload.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-fail-upload.la
Test unit-wopi-fail-upload passed. Finished in 18s.

Running unit-wopi-documentconflict | unit-wopi-documentconflict.log | unit-wopi-documentconflict.trs ../test/run_unit.sh --test-name unit-wopi-documentconflict.la --log-file unit-wopi-documentconflict.log --trs-file unit-wopi-documentconflict.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-documentconflict.la
Test unit-wopi-documentconflict passed. Finished in 16s.

Running unit-load-torture | unit-load-torture.log | unit-load-torture.trs ../test/run_unit.sh --test-name unit-load-torture.la --log-file unit-load-torture.log --trs-file unit-load-torture.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-load-torture.la
Test unit-insert-delete passed. Finished in 58s.

Running unit-wopi-save-on-exit | unit-wopi-save-on-exit.log | unit-wopi-save-on-exit.trs ../test/run_unit.sh --test-name unit-wopi-save-on-exit.la --log-file unit-wopi-save-on-exit.log --trs-file unit-wopi-save-on-exit.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-save-on-exit.la
Test unit-load-torture passed. Finished in 8s.

Running unit-crash | unit-crash.log | unit-crash.trs ../test/run_unit.sh --test-name unit-crash.la --log-file unit-crash.log --trs-file unit-crash.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-crash.la
Test unit-wopi-save-on-exit passed. Finished in 16s.

Running unit-integration | unit-integration.log | unit-integration.trs ../test/run_unit.sh --test-name unit-integration.la --log-file unit-integration.log --trs-file unit-integration.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-integration.la
Test unit-crash passed. Finished in 13s.

Running unit-calc | unit-calc.log | unit-calc.trs ../test/run_unit.sh --test-name unit-calc.la --log-file unit-calc.log --trs-file unit-calc.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-calc.la
Test unit-calc passed. Finished in 6s.

Running unit-wopi-fileurl | unit-wopi-fileurl.log | unit-wopi-fileurl.trs ../test/run_unit.sh --test-name unit-wopi-fileurl.la --log-file unit-wopi-fileurl.log --trs-file unit-wopi-fileurl.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-fileurl.la
Test unit-integration passed. Finished in 8s.

Running unit-copy-paste | unit-copy-paste.log | unit-copy-paste.trs ../test/run_unit.sh --test-name unit-copy-paste.la --log-file unit-copy-paste.log --trs-file unit-copy-paste.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-copy-paste.la
Test unit-copy-paste passed. Finished in 7s.

Running unit-http | unit-http.log | unit-http.trs ../test/run_unit.sh --test-name unit-http.la --log-file unit-http.log --trs-file unit-http.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-http.la
Test unit-wopi-fileurl passed. Finished in 9s.

Running unit-wopi-async-upload-modify | unit-wopi-async-upload-modify.log | unit-wopi-async-upload-modify.trs ../test/run_unit.sh --test-name unit-wopi-async-upload-modify.la --log-file unit-wopi-async-upload-modify.log --trs-file unit-wopi-async-upload-modify.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-async-upload-modify.la
Test unit-http passed. Finished in 5s.

Running unit-wopi-temp | unit-wopi-temp.log | unit-wopi-temp.trs ../test/run_unit.sh --test-name unit-wopi-temp.la --log-file unit-wopi-temp.log --trs-file unit-wopi-temp.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-temp.la
Test unit-wopi-async-upload-modify passed. Finished in 8s.

Running unit-cursor | unit-cursor.log | unit-cursor.trs ../test/run_unit.sh --test-name unit-cursor.la --log-file unit-cursor.log --trs-file unit-cursor.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-cursor.la
Test unit-wopi-temp passed. Finished in 7s.

Running unit-session | unit-session.log | unit-session.trs ../test/run_unit.sh --test-name unit-session.la --log-file unit-session.log --trs-file unit-session.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-session.la
Test unit-cursor passed. Finished in 5s.

Running unit-wopi-languages | unit-wopi-languages.log | unit-wopi-languages.trs ../test/run_unit.sh --test-name unit-wopi-languages.la --log-file unit-wopi-languages.log --trs-file unit-wopi-languages.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-languages.la
Test unit-session passed. Finished in 5s.

Running unit-render-shape | unit-render-shape.log | unit-render-shape.trs ../test/run_unit.sh --test-name unit-render-shape.la --log-file unit-render-shape.log --trs-file unit-render-shape.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-render-shape.la
Test unit-wopi-languages passed. Finished in 7s.

Running unit-wopi-versionrestore | unit-wopi-versionrestore.log | unit-wopi-versionrestore.trs ../test/run_unit.sh --test-name unit-wopi-versionrestore.la --log-file unit-wopi-versionrestore.log --trs-file unit-wopi-versionrestore.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-versionrestore.la
Test unit-render-shape passed. Finished in 5s.

Running unit-wopi-async-upload-close | unit-wopi-async-upload-close.log | unit-wopi-async-upload-close.trs ../test/run_unit.sh --test-name unit-wopi-async-upload-close.la --log-file unit-wopi-async-upload-close.log --trs-file unit-wopi-async-upload-close.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-async-upload-close.la
Test unit-wopi-versionrestore passed. Finished in 7s.

Running unit-wopi | unit-wopi.log | unit-wopi.trs ../test/run_unit.sh --test-name unit-wopi.la --log-file unit-wopi.log --trs-file unit-wopi.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi.la
Test unit-wopi-async-upload-close passed. Finished in 7s.

Running unit-render-search-result | unit-render-search-result.log | unit-render-search-result.trs ../test/run_unit.sh --test-name unit-render-search-result.la --log-file unit-render-search-result.log --trs-file unit-render-search-result.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-render-search-result.la
Test unit-render-search-result passed. Finished in 5s.

Running unit-tiff-load | unit-tiff-load.log | unit-tiff-load.trs ../test/run_unit.sh --test-name unit-tiff-load.la --log-file unit-tiff-load.log --trs-file unit-tiff-load.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-tiff-load.la
Test unit-wopi passed. Finished in 7s.

Running unit_wopi_renamefile | unit_wopi_renamefile.log | unit_wopi_renamefile.trs ../test/run_unit.sh --test-name unit_wopi_renamefile.la --log-file unit_wopi_renamefile.log --trs-file unit_wopi_renamefile.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit_wopi_renamefile.la
Test unit-tiff-load passed. Finished in 4s.

Running unit-wopi-async-upload-modifyclose | unit-wopi-async-upload-modifyclose.log | unit-wopi-async-upload-modifyclose.trs ../test/run_unit.sh --test-name unit-wopi-async-upload-modifyclose.la --log-file unit-wopi-async-upload-modifyclose.log --trs-file unit-wopi-async-upload-modifyclose.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-async-upload-modifyclose.la
Test unit_wopi_renamefile passed. Finished in 7s.

Running unit-storage | unit-storage.log | unit-storage.trs ../test/run_unit.sh --test-name unit-storage.la --log-file unit-storage.log --trs-file unit-storage.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-storage.la
Test unit-wopi-async-upload-modifyclose passed. Finished in 7s.

Running unit-wopi-stuck-save | unit-wopi-stuck-save.log | unit-wopi-stuck-save.trs ../test/run_unit.sh --test-name unit-wopi-stuck-save.la --log-file unit-wopi-stuck-save.log --trs-file unit-wopi-stuck-save.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-stuck-save.la
Test unit-storage passed. Finished in 8s.

Running unit-rendering-options | unit-rendering-options.log | unit-rendering-options.trs ../test/run_unit.sh --test-name unit-rendering-options.la --log-file unit-rendering-options.log --trs-file unit-rendering-options.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-rendering-options.la
Test unit-rendering-options passed. Finished in 4s.

Running unit-paste | unit-paste.log | unit-paste.trs ../test/run_unit.sh --test-name unit-paste.la --log-file unit-paste.log --trs-file unit-paste.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-paste.la
Test unit-paste passed. Finished in 5s.

Running unit-large-paste | unit-large-paste.log | unit-large-paste.trs ../test/run_unit.sh --test-name unit-large-paste.la --log-file unit-large-paste.log --trs-file unit-large-paste.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-large-paste.la
Test unit-large-paste passed. Finished in 4s.

Running unit_wopi_watermark | unit_wopi_watermark.log | unit_wopi_watermark.trs ../test/run_unit.sh --test-name unit_wopi_watermark.la --log-file unit_wopi_watermark.log --trs-file unit_wopi_watermark.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit_wopi_watermark.la
Test unit_wopi_watermark passed. Finished in 7s.

Running unit-wopi-crash-modified | unit-wopi-crash-modified.log | unit-wopi-crash-modified.trs ../test/run_unit.sh --test-name unit-wopi-crash-modified.la --log-file unit-wopi-crash-modified.log --trs-file unit-wopi-crash-modified.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-crash-modified.la
Test unit-wopi-crash-modified passed. Finished in 7s.

Running unit-typing | unit-typing.log | unit-typing.trs ../test/run_unit.sh --test-name unit-typing.la --log-file unit-typing.log --trs-file unit-typing.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-typing.la
Test unit-wopi-stuck-save passed. Finished in 34s.

Running unit-wopi-httpredirectloop | unit-wopi-httpredirectloop.log | unit-wopi-httpredirectloop.trs ../test/run_unit.sh --test-name unit-wopi-httpredirectloop.la --log-file unit-wopi-httpredirectloop.log --trs-file unit-wopi-httpredirectloop.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-httpredirectloop.la
Test unit-typing passed. Finished in 5s.

Running unit-wopi-httpredirect | unit-wopi-httpredirect.log | unit-wopi-httpredirect.trs ../test/run_unit.sh --test-name unit-wopi-httpredirect.la --log-file unit-wopi-httpredirect.log --trs-file unit-wopi-httpredirect.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-httpredirect.la
Test unit-wopi-httpredirectloop passed. Finished in 5s.

Running unit-wopi-loadencoded | unit-wopi-loadencoded.log | unit-wopi-loadencoded.trs ../test/run_unit.sh --test-name unit-wopi-loadencoded.la --log-file unit-wopi-loadencoded.log --trs-file unit-wopi-loadencoded.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-loadencoded.la
Test unit-wopi-httpredirect passed. Finished in 6s.

Running unit-load | unit-load.log | unit-load.trs ../test/run_unit.sh --test-name unit-load.la --log-file unit-load.log --trs-file unit-load.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-load.la
Test unit-wopi-loadencoded passed. Finished in 6s.

Running unit-wopi-lock | unit-wopi-lock.log | unit-wopi-lock.trs ../test/run_unit.sh --test-name unit-wopi-lock.la --log-file unit-wopi-lock.log --trs-file unit-wopi-lock.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-lock.la
Test unit-load passed. Finished in 4s.

Running unit-oauth | unit-oauth.log | unit-oauth.trs ../test/run_unit.sh --test-name unit-oauth.la --log-file unit-oauth.log --trs-file unit-oauth.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-oauth.la
Test unit-wopi-lock passed. Finished in 6s.

Running unit-wopi-httpheaders | unit-wopi-httpheaders.log | unit-wopi-httpheaders.trs ../test/run_unit.sh --test-name unit-wopi-httpheaders.la --log-file unit-wopi-httpheaders.log --trs-file unit-wopi-httpheaders.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-httpheaders.la
Test unit-oauth passed. Finished in 7s.

Running unit-wopi-ownertermination | unit-wopi-ownertermination.log | unit-wopi-ownertermination.trs ../test/run_unit.sh --test-name unit-wopi-ownertermination.la --log-file unit-wopi-ownertermination.log --trs-file unit-wopi-ownertermination.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-ownertermination.la
Test unit-wopi-ownertermination passed. Finished in 3s.

Running unit-prefork | unit-prefork.log | unit-prefork.trs ../test/run_unit.sh --test-name unit-prefork.la --log-file unit-prefork.log --trs-file unit-prefork.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-prefork.la
Test unit-wopi-httpheaders passed. Finished in 5s.

Running unit-hosting | unit-hosting.log | unit-hosting.trs ../test/run_unit.sh --test-name unit-hosting.la --log-file unit-hosting.log --trs-file unit-hosting.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-hosting.la
Test unit-hosting passed. Finished in 4s.

Running unit-bad-doc-load | unit-bad-doc-load.log | unit-bad-doc-load.trs ../test/run_unit.sh --test-name unit-bad-doc-load.la --log-file unit-bad-doc-load.log --trs-file unit-bad-doc-load.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-bad-doc-load.la
Test unit-prefork passed. Finished in 5s.

Running unit-tilecache | unit-tilecache.log | unit-tilecache.trs ../test/run_unit.sh --test-name unit-tilecache.la --log-file unit-tilecache.log --trs-file unit-tilecache.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-tilecache.la
Test unit-tilecache passed. Finished in 3s.

Running unit-timeout | unit-timeout.log | unit-timeout.trs ../test/run_unit.sh --test-name unit-timeout.la --log-file unit-timeout.log --trs-file unit-timeout.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-timeout.la
Test unit-bad-doc-load passed. Finished in 4s.

Running unit-base | unit-base.log | unit-base.trs ../test/run_unit.sh --test-name unit-base.la --log-file unit-base.log --trs-file unit-base.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-base.la
Test unit-timeout passed. Finished in 3s.

Running unithttplib | unithttplib.log | unithttplib.trs ../test/run_unit_standalone.sh --test-name unithttplib --log-file unithttplib.log --trs-file unithttplib.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unithttplib
Test unit-base passed. Finished in 3s.
Test unithttplib passed. Finished in 2s.
============================================================================
Testsuite summary for coolwsd 22.05.3.1
============================================================================
# TOTAL: 52
# PASS:  52
# SKIP:  0
# XFAIL: 0
# FAIL:  0
# XPASS: 0
# ERROR: 0
============================================================================
make[3]: Leaving directory '/home/ash/prj/lo/online/test'
make[2]: Leaving directory '/home/ash/prj/lo/online/test'
make[1]: Leaving directory '/home/ash/prj/lo/online/test'
Making check in cypress_test
make[1]: Entering directory '/home/ash/prj/lo/online/cypress_test'
make  check-local
make[2]: Entering directory '/home/ash/prj/lo/online/cypress_test'
make[2]: Nothing to be done for 'check-local'.
make[2]: Leaving directory '/home/ash/prj/lo/online/cypress_test'
make[1]: Leaving directory '/home/ash/prj/lo/online/cypress_test'

real	4m13.177s
user	3m56.326s
sys	0m48.770s

real	4m13.181s
user	3m56.329s
sys	0m48.771s

>>> 09-20:21:48 Run #2: build -j2 check

commit 2d795237cc301afc8f54f849ac765b6ab825f391
Author: Ashod Nakashian <ashod.nakashian@collabora.co.uk>

    wsd: test: killpoco for UnitTyping
Making check in .
make[1]: Entering directory '/home/ash/prj/lo/online'
sudo /bin/setcap cap_fowner,cap_chown,cap_mknod,cap_sys_chroot=ep coolforkit && sudo /bin/setcap cap_sys_admin=ep coolmount
make[1]: Leaving directory '/home/ash/prj/lo/online'
Making check in browser
make[1]: Entering directory '/home/ash/prj/lo/online/browser'
make  check-am
make[2]: Entering directory '/home/ash/prj/lo/online/browser'
build cool completed
make  check-local
make[3]: Entering directory '/home/ash/prj/lo/online/browser'
Running mocha tests...
Mocha tests finished successfully. Results in /home/ash/prj/lo/online/browser/mocha.log
make[3]: Leaving directory '/home/ash/prj/lo/online/browser'
make[2]: Leaving directory '/home/ash/prj/lo/online/browser'
make[1]: Leaving directory '/home/ash/prj/lo/online/browser'
Making check in test
make[1]: Entering directory '/home/ash/prj/lo/online/test'

Running build-time unit tests.  For more thorough testing, please run 'make check'.
Test output is in /home/ash/prj/lo/online/test/test.log and is displayed on failure.

Done test all-local
Cleaning up...

Logging at trace level to file: /tmp/coolwsd.log
make  fakesockettest
make[2]: Entering directory '/home/ash/prj/lo/online/test'
make[2]: 'fakesockettest' is up to date.
make[2]: Leaving directory '/home/ash/prj/lo/online/test'
make  check-TESTS check-local
make[2]: Entering directory '/home/ash/prj/lo/online/test'
Cleaning up...

Logging at trace level to file: /tmp/coolwsd.log
FakeSocketTest::testBasic. : OK

Done test check-local
make[3]: Entering directory '/home/ash/prj/lo/online/test'

Running unit-wopi-async-slow | unit-wopi-async-slow.log | unit-wopi-async-slow.trs ../test/run_unit.sh --test-name unit-wopi-async-slow.la --log-file unit-wopi-async-slow.log --trs-file unit-wopi-async-slow.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-async-slow.la

Running unit-tiletest | unit-tiletest.log | unit-tiletest.trs ../test/run_unit.sh --test-name unit-tiletest.la --log-file unit-tiletest.log --trs-file unit-tiletest.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-tiletest.la
Test unit-wopi-async-slow passed. Finished in 5s.

Running unit-each-view | unit-each-view.log | unit-each-view.trs ../test/run_unit.sh --test-name unit-each-view.la --log-file unit-each-view.log --trs-file unit-each-view.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-each-view.la
Test unit-each-view passed. Finished in 9s.

Running unit-httpws | unit-httpws.log | unit-httpws.trs ../test/run_unit.sh --test-name unit-httpws.la --log-file unit-httpws.log --trs-file unit-httpws.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-httpws.la
Test unit-httpws passed. Finished in 31s.

Running unit-insert-delete | unit-insert-delete.log | unit-insert-delete.trs ../test/run_unit.sh --test-name unit-insert-delete.la --log-file unit-insert-delete.log --trs-file unit-insert-delete.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-insert-delete.la
Test unit-tiletest passed. Finished in 56s.

Running unit-uno-command | unit-uno-command.log | unit-uno-command.trs ../test/run_unit.sh --test-name unit-uno-command.la --log-file unit-uno-command.log --trs-file unit-uno-command.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-uno-command.la
Test unit-uno-command passed. Finished in 8s.

Running unit-wopi-fail-upload | unit-wopi-fail-upload.log | unit-wopi-fail-upload.trs ../test/run_unit.sh --test-name unit-wopi-fail-upload.la --log-file unit-wopi-fail-upload.log --trs-file unit-wopi-fail-upload.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-fail-upload.la
Test unit-wopi-fail-upload passed. Finished in 18s.

Running unit-wopi-documentconflict | unit-wopi-documentconflict.log | unit-wopi-documentconflict.trs ../test/run_unit.sh --test-name unit-wopi-documentconflict.la --log-file unit-wopi-documentconflict.log --trs-file unit-wopi-documentconflict.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-documentconflict.la
Test unit-wopi-documentconflict passed. Finished in 16s.

Running unit-load-torture | unit-load-torture.log | unit-load-torture.trs ../test/run_unit.sh --test-name unit-load-torture.la --log-file unit-load-torture.log --trs-file unit-load-torture.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-load-torture.la
Test unit-insert-delete passed. Finished in 58s.

Running unit-wopi-save-on-exit | unit-wopi-save-on-exit.log | unit-wopi-save-on-exit.trs ../test/run_unit.sh --test-name unit-wopi-save-on-exit.la --log-file unit-wopi-save-on-exit.log --trs-file unit-wopi-save-on-exit.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-save-on-exit.la
Test unit-load-torture passed. Finished in 8s.

Running unit-crash | unit-crash.log | unit-crash.trs ../test/run_unit.sh --test-name unit-crash.la --log-file unit-crash.log --trs-file unit-crash.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-crash.la
Test unit-wopi-save-on-exit passed. Finished in 16s.

Running unit-integration | unit-integration.log | unit-integration.trs ../test/run_unit.sh --test-name unit-integration.la --log-file unit-integration.log --trs-file unit-integration.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-integration.la
Test unit-crash passed. Finished in 13s.

Running unit-calc | unit-calc.log | unit-calc.trs ../test/run_unit.sh --test-name unit-calc.la --log-file unit-calc.log --trs-file unit-calc.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-calc.la
Test unit-calc passed. Finished in 6s.

Running unit-wopi-fileurl | unit-wopi-fileurl.log | unit-wopi-fileurl.trs ../test/run_unit.sh --test-name unit-wopi-fileurl.la --log-file unit-wopi-fileurl.log --trs-file unit-wopi-fileurl.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-fileurl.la
Test unit-integration passed. Finished in 8s.

Running unit-copy-paste | unit-copy-paste.log | unit-copy-paste.trs ../test/run_unit.sh --test-name unit-copy-paste.la --log-file unit-copy-paste.log --trs-file unit-copy-paste.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-copy-paste.la
Test unit-copy-paste passed. Finished in 7s.

Running unit-http | unit-http.log | unit-http.trs ../test/run_unit.sh --test-name unit-http.la --log-file unit-http.log --trs-file unit-http.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-http.la
Test unit-wopi-fileurl passed. Finished in 9s.

Running unit-wopi-async-upload-modify | unit-wopi-async-upload-modify.log | unit-wopi-async-upload-modify.trs ../test/run_unit.sh --test-name unit-wopi-async-upload-modify.la --log-file unit-wopi-async-upload-modify.log --trs-file unit-wopi-async-upload-modify.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-async-upload-modify.la
Test unit-http passed. Finished in 6s.

Running unit-wopi-temp | unit-wopi-temp.log | unit-wopi-temp.trs ../test/run_unit.sh --test-name unit-wopi-temp.la --log-file unit-wopi-temp.log --trs-file unit-wopi-temp.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-temp.la
Test unit-wopi-async-upload-modify passed. Finished in 8s.

Running unit-cursor | unit-cursor.log | unit-cursor.trs ../test/run_unit.sh --test-name unit-cursor.la --log-file unit-cursor.log --trs-file unit-cursor.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-cursor.la
Test unit-wopi-temp passed. Finished in 6s.

Running unit-session | unit-session.log | unit-session.trs ../test/run_unit.sh --test-name unit-session.la --log-file unit-session.log --trs-file unit-session.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-session.la
Test unit-cursor passed. Finished in 5s.

Running unit-wopi-languages | unit-wopi-languages.log | unit-wopi-languages.trs ../test/run_unit.sh --test-name unit-wopi-languages.la --log-file unit-wopi-languages.log --trs-file unit-wopi-languages.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-languages.la
Test unit-session passed. Finished in 5s.

Running unit-render-shape | unit-render-shape.log | unit-render-shape.trs ../test/run_unit.sh --test-name unit-render-shape.la --log-file unit-render-shape.log --trs-file unit-render-shape.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-render-shape.la
Test unit-wopi-languages passed. Finished in 7s.

Running unit-wopi-versionrestore | unit-wopi-versionrestore.log | unit-wopi-versionrestore.trs ../test/run_unit.sh --test-name unit-wopi-versionrestore.la --log-file unit-wopi-versionrestore.log --trs-file unit-wopi-versionrestore.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-versionrestore.la
Test unit-render-shape passed. Finished in 5s.

Running unit-wopi-async-upload-close | unit-wopi-async-upload-close.log | unit-wopi-async-upload-close.trs ../test/run_unit.sh --test-name unit-wopi-async-upload-close.la --log-file unit-wopi-async-upload-close.log --trs-file unit-wopi-async-upload-close.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-async-upload-close.la
Test unit-wopi-versionrestore passed. Finished in 6s.

Running unit-wopi | unit-wopi.log | unit-wopi.trs ../test/run_unit.sh --test-name unit-wopi.la --log-file unit-wopi.log --trs-file unit-wopi.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi.la
Test unit-wopi-async-upload-close passed. Finished in 8s.

Running unit-render-search-result | unit-render-search-result.log | unit-render-search-result.trs ../test/run_unit.sh --test-name unit-render-search-result.la --log-file unit-render-search-result.log --trs-file unit-render-search-result.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-render-search-result.la
Test unit-wopi passed. Finished in 7s.

Running unit-tiff-load | unit-tiff-load.log | unit-tiff-load.trs ../test/run_unit.sh --test-name unit-tiff-load.la --log-file unit-tiff-load.log --trs-file unit-tiff-load.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-tiff-load.la
Test unit-render-search-result passed. Finished in 4s.

Running unit_wopi_renamefile | unit_wopi_renamefile.log | unit_wopi_renamefile.trs ../test/run_unit.sh --test-name unit_wopi_renamefile.la --log-file unit_wopi_renamefile.log --trs-file unit_wopi_renamefile.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit_wopi_renamefile.la
Test unit-tiff-load passed. Finished in 5s.

Running unit-wopi-async-upload-modifyclose | unit-wopi-async-upload-modifyclose.log | unit-wopi-async-upload-modifyclose.trs ../test/run_unit.sh --test-name unit-wopi-async-upload-modifyclose.la --log-file unit-wopi-async-upload-modifyclose.log --trs-file unit-wopi-async-upload-modifyclose.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-async-upload-modifyclose.la
Test unit_wopi_renamefile passed. Finished in 7s.

Running unit-storage | unit-storage.log | unit-storage.trs ../test/run_unit.sh --test-name unit-storage.la --log-file unit-storage.log --trs-file unit-storage.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-storage.la
Test unit-wopi-async-upload-modifyclose passed. Finished in 7s.

Running unit-wopi-stuck-save | unit-wopi-stuck-save.log | unit-wopi-stuck-save.trs ../test/run_unit.sh --test-name unit-wopi-stuck-save.la --log-file unit-wopi-stuck-save.log --trs-file unit-wopi-stuck-save.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-stuck-save.la
Test unit-storage passed. Finished in 8s.

Running unit-rendering-options | unit-rendering-options.log | unit-rendering-options.trs ../test/run_unit.sh --test-name unit-rendering-options.la --log-file unit-rendering-options.log --trs-file unit-rendering-options.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-rendering-options.la
Test unit-rendering-options passed. Finished in 4s.

Running unit-paste | unit-paste.log | unit-paste.trs ../test/run_unit.sh --test-name unit-paste.la --log-file unit-paste.log --trs-file unit-paste.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-paste.la
Test unit-paste passed. Finished in 4s.

Running unit-large-paste | unit-large-paste.log | unit-large-paste.trs ../test/run_unit.sh --test-name unit-large-paste.la --log-file unit-large-paste.log --trs-file unit-large-paste.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-large-paste.la
Test unit-large-paste passed. Finished in 5s.

Running unit_wopi_watermark | unit_wopi_watermark.log | unit_wopi_watermark.trs ../test/run_unit.sh --test-name unit_wopi_watermark.la --log-file unit_wopi_watermark.log --trs-file unit_wopi_watermark.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit_wopi_watermark.la
Test unit_wopi_watermark passed. Finished in 6s.

Running unit-wopi-crash-modified | unit-wopi-crash-modified.log | unit-wopi-crash-modified.trs ../test/run_unit.sh --test-name unit-wopi-crash-modified.la --log-file unit-wopi-crash-modified.log --trs-file unit-wopi-crash-modified.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-crash-modified.la
Test unit-wopi-crash-modified passed. Finished in 7s.

Running unit-typing | unit-typing.log | unit-typing.trs ../test/run_unit.sh --test-name unit-typing.la --log-file unit-typing.log --trs-file unit-typing.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-typing.la
Test unit-wopi-stuck-save passed. Finished in 34s.

Running unit-wopi-httpredirectloop | unit-wopi-httpredirectloop.log | unit-wopi-httpredirectloop.trs ../test/run_unit.sh --test-name unit-wopi-httpredirectloop.la --log-file unit-wopi-httpredirectloop.log --trs-file unit-wopi-httpredirectloop.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-httpredirectloop.la
Test unit-typing passed. Finished in 5s.

Running unit-wopi-httpredirect | unit-wopi-httpredirect.log | unit-wopi-httpredirect.trs ../test/run_unit.sh --test-name unit-wopi-httpredirect.la --log-file unit-wopi-httpredirect.log --trs-file unit-wopi-httpredirect.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-httpredirect.la
Test unit-wopi-httpredirectloop passed. Finished in 5s.

Running unit-wopi-loadencoded | unit-wopi-loadencoded.log | unit-wopi-loadencoded.trs ../test/run_unit.sh --test-name unit-wopi-loadencoded.la --log-file unit-wopi-loadencoded.log --trs-file unit-wopi-loadencoded.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-loadencoded.la
Test unit-wopi-httpredirect passed. Finished in 5s.

Running unit-load | unit-load.log | unit-load.trs ../test/run_unit.sh --test-name unit-load.la --log-file unit-load.log --trs-file unit-load.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-load.la
Test unit-load passed. Finished in 4s.

Running unit-wopi-lock | unit-wopi-lock.log | unit-wopi-lock.trs ../test/run_unit.sh --test-name unit-wopi-lock.la --log-file unit-wopi-lock.log --trs-file unit-wopi-lock.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-lock.la
Test unit-wopi-loadencoded passed. Finished in 6s.

Running unit-oauth | unit-oauth.log | unit-oauth.trs ../test/run_unit.sh --test-name unit-oauth.la --log-file unit-oauth.log --trs-file unit-oauth.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-oauth.la
Test unit-wopi-lock passed. Finished in 6s.

Running unit-wopi-httpheaders | unit-wopi-httpheaders.log | unit-wopi-httpheaders.trs ../test/run_unit.sh --test-name unit-wopi-httpheaders.la --log-file unit-wopi-httpheaders.log --trs-file unit-wopi-httpheaders.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-httpheaders.la
Test unit-oauth passed. Finished in 6s.

Running unit-wopi-ownertermination | unit-wopi-ownertermination.log | unit-wopi-ownertermination.trs ../test/run_unit.sh --test-name unit-wopi-ownertermination.la --log-file unit-wopi-ownertermination.log --trs-file unit-wopi-ownertermination.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-ownertermination.la
Test unit-wopi-ownertermination passed. Finished in 4s.

Running unit-prefork | unit-prefork.log | unit-prefork.trs ../test/run_unit.sh --test-name unit-prefork.la --log-file unit-prefork.log --trs-file unit-prefork.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-prefork.la
Test unit-wopi-httpheaders passed. Finished in 6s.

Running unit-hosting | unit-hosting.log | unit-hosting.trs ../test/run_unit.sh --test-name unit-hosting.la --log-file unit-hosting.log --trs-file unit-hosting.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-hosting.la
Test unit-hosting passed. Finished in 3s.

Running unit-bad-doc-load | unit-bad-doc-load.log | unit-bad-doc-load.trs ../test/run_unit.sh --test-name unit-bad-doc-load.la --log-file unit-bad-doc-load.log --trs-file unit-bad-doc-load.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-bad-doc-load.la
Test unit-prefork passed. Finished in 5s.

Running unit-tilecache | unit-tilecache.log | unit-tilecache.trs ../test/run_unit.sh --test-name unit-tilecache.la --log-file unit-tilecache.log --trs-file unit-tilecache.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-tilecache.la
Test unit-tilecache passed. Finished in 2s.

Running unit-timeout | unit-timeout.log | unit-timeout.trs ../test/run_unit.sh --test-name unit-timeout.la --log-file unit-timeout.log --trs-file unit-timeout.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-timeout.la
Test unit-bad-doc-load passed. Finished in 4s.

Running unit-base | unit-base.log | unit-base.trs ../test/run_unit.sh --test-name unit-base.la --log-file unit-base.log --trs-file unit-base.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-base.la
Test unit-timeout passed. Finished in 3s.

Running unithttplib | unithttplib.log | unithttplib.trs ../test/run_unit_standalone.sh --test-name unithttplib --log-file unithttplib.log --trs-file unithttplib.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unithttplib
Test unit-base passed. Finished in 3s.
Test unithttplib passed. Finished in 3s.
============================================================================
Testsuite summary for coolwsd 22.05.3.1
============================================================================
# TOTAL: 52
# PASS:  52
# SKIP:  0
# XFAIL: 0
# FAIL:  0
# XPASS: 0
# ERROR: 0
============================================================================
make[3]: Leaving directory '/home/ash/prj/lo/online/test'
make[2]: Leaving directory '/home/ash/prj/lo/online/test'
make[1]: Leaving directory '/home/ash/prj/lo/online/test'
Making check in cypress_test
make[1]: Entering directory '/home/ash/prj/lo/online/cypress_test'
make  check-local
make[2]: Entering directory '/home/ash/prj/lo/online/cypress_test'
make[2]: Nothing to be done for 'check-local'.
make[2]: Leaving directory '/home/ash/prj/lo/online/cypress_test'
make[1]: Leaving directory '/home/ash/prj/lo/online/cypress_test'

real	4m10.814s
user	3m52.870s
sys	0m48.596s

real	4m10.817s
user	3m52.871s
sys	0m48.599s

>>> 09-20:25:59 Run #3: build -j2 check

commit 2d795237cc301afc8f54f849ac765b6ab825f391
Author: Ashod Nakashian <ashod.nakashian@collabora.co.uk>

    wsd: test: killpoco for UnitTyping
Making check in .
make[1]: Entering directory '/home/ash/prj/lo/online'
sudo /bin/setcap cap_fowner,cap_chown,cap_mknod,cap_sys_chroot=ep coolforkit && sudo /bin/setcap cap_sys_admin=ep coolmount
make[1]: Leaving directory '/home/ash/prj/lo/online'
Making check in browser
make[1]: Entering directory '/home/ash/prj/lo/online/browser'
make  check-am
make[2]: Entering directory '/home/ash/prj/lo/online/browser'
build cool completed
make  check-local
make[3]: Entering directory '/home/ash/prj/lo/online/browser'
Running mocha tests...
Mocha tests finished successfully. Results in /home/ash/prj/lo/online/browser/mocha.log
make[3]: Leaving directory '/home/ash/prj/lo/online/browser'
make[2]: Leaving directory '/home/ash/prj/lo/online/browser'
make[1]: Leaving directory '/home/ash/prj/lo/online/browser'
Making check in test
make[1]: Entering directory '/home/ash/prj/lo/online/test'

Running build-time unit tests.  For more thorough testing, please run 'make check'.
Test output is in /home/ash/prj/lo/online/test/test.log and is displayed on failure.

Done test all-local
Cleaning up...

Logging at trace level to file: /tmp/coolwsd.log
make  fakesockettest
make[2]: Entering directory '/home/ash/prj/lo/online/test'
make[2]: 'fakesockettest' is up to date.
make[2]: Leaving directory '/home/ash/prj/lo/online/test'
make  check-TESTS check-local
make[2]: Entering directory '/home/ash/prj/lo/online/test'
Cleaning up...

Logging at trace level to file: /tmp/coolwsd.log
FakeSocketTest::testBasic. : OK

Done test check-local
make[3]: Entering directory '/home/ash/prj/lo/online/test'

Running unit-wopi-async-slow | unit-wopi-async-slow.log | unit-wopi-async-slow.trs ../test/run_unit.sh --test-name unit-wopi-async-slow.la --log-file unit-wopi-async-slow.log --trs-file unit-wopi-async-slow.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-async-slow.la

Running unit-tiletest | unit-tiletest.log | unit-tiletest.trs ../test/run_unit.sh --test-name unit-tiletest.la --log-file unit-tiletest.log --trs-file unit-tiletest.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-tiletest.la
Test unit-wopi-async-slow passed. Finished in 5s.

Running unit-each-view | unit-each-view.log | unit-each-view.trs ../test/run_unit.sh --test-name unit-each-view.la --log-file unit-each-view.log --trs-file unit-each-view.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-each-view.la
Test unit-each-view passed. Finished in 10s.

Running unit-httpws | unit-httpws.log | unit-httpws.trs ../test/run_unit.sh --test-name unit-httpws.la --log-file unit-httpws.log --trs-file unit-httpws.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-httpws.la
Test unit-httpws passed. Finished in 31s.

Running unit-insert-delete | unit-insert-delete.log | unit-insert-delete.trs ../test/run_unit.sh --test-name unit-insert-delete.la --log-file unit-insert-delete.log --trs-file unit-insert-delete.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-insert-delete.la
Test unit-tiletest passed. Finished in 56s.

Running unit-uno-command | unit-uno-command.log | unit-uno-command.trs ../test/run_unit.sh --test-name unit-uno-command.la --log-file unit-uno-command.log --trs-file unit-uno-command.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-uno-command.la
Test unit-uno-command passed. Finished in 7s.

Running unit-wopi-fail-upload | unit-wopi-fail-upload.log | unit-wopi-fail-upload.trs ../test/run_unit.sh --test-name unit-wopi-fail-upload.la --log-file unit-wopi-fail-upload.log --trs-file unit-wopi-fail-upload.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-fail-upload.la
Test unit-wopi-fail-upload passed. Finished in 19s.

Running unit-wopi-documentconflict | unit-wopi-documentconflict.log | unit-wopi-documentconflict.trs ../test/run_unit.sh --test-name unit-wopi-documentconflict.la --log-file unit-wopi-documentconflict.log --trs-file unit-wopi-documentconflict.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-documentconflict.la
Test unit-wopi-documentconflict passed. Finished in 16s.

Running unit-load-torture | unit-load-torture.log | unit-load-torture.trs ../test/run_unit.sh --test-name unit-load-torture.la --log-file unit-load-torture.log --trs-file unit-load-torture.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-load-torture.la
Test unit-insert-delete passed. Finished in 57s.

Running unit-wopi-save-on-exit | unit-wopi-save-on-exit.log | unit-wopi-save-on-exit.trs ../test/run_unit.sh --test-name unit-wopi-save-on-exit.la --log-file unit-wopi-save-on-exit.log --trs-file unit-wopi-save-on-exit.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-save-on-exit.la
Test unit-load-torture passed. Finished in 8s.

Running unit-crash | unit-crash.log | unit-crash.trs ../test/run_unit.sh --test-name unit-crash.la --log-file unit-crash.log --trs-file unit-crash.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-crash.la
Test unit-crash passed. Finished in 13s.

Running unit-integration | unit-integration.log | unit-integration.trs ../test/run_unit.sh --test-name unit-integration.la --log-file unit-integration.log --trs-file unit-integration.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-integration.la
Test unit-wopi-save-on-exit passed. Finished in 17s.

Running unit-calc | unit-calc.log | unit-calc.trs ../test/run_unit.sh --test-name unit-calc.la --log-file unit-calc.log --trs-file unit-calc.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-calc.la
Test unit-calc passed. Finished in 6s.

Running unit-wopi-fileurl | unit-wopi-fileurl.log | unit-wopi-fileurl.trs ../test/run_unit.sh --test-name unit-wopi-fileurl.la --log-file unit-wopi-fileurl.log --trs-file unit-wopi-fileurl.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-fileurl.la
Test unit-integration passed. Finished in 7s.

Running unit-copy-paste | unit-copy-paste.log | unit-copy-paste.trs ../test/run_unit.sh --test-name unit-copy-paste.la --log-file unit-copy-paste.log --trs-file unit-copy-paste.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-copy-paste.la
Test unit-copy-paste passed. Finished in 7s.

Running unit-http | unit-http.log | unit-http.trs ../test/run_unit.sh --test-name unit-http.la --log-file unit-http.log --trs-file unit-http.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-http.la
Test unit-wopi-fileurl passed. Finished in 9s.

Running unit-wopi-async-upload-modify | unit-wopi-async-upload-modify.log | unit-wopi-async-upload-modify.trs ../test/run_unit.sh --test-name unit-wopi-async-upload-modify.la --log-file unit-wopi-async-upload-modify.log --trs-file unit-wopi-async-upload-modify.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-async-upload-modify.la
Test unit-http passed. Finished in 5s.

Running unit-wopi-temp | unit-wopi-temp.log | unit-wopi-temp.trs ../test/run_unit.sh --test-name unit-wopi-temp.la --log-file unit-wopi-temp.log --trs-file unit-wopi-temp.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-temp.la
Test unit-wopi-async-upload-modify passed. Finished in 7s.

Running unit-cursor | unit-cursor.log | unit-cursor.trs ../test/run_unit.sh --test-name unit-cursor.la --log-file unit-cursor.log --trs-file unit-cursor.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-cursor.la
Test unit-wopi-temp passed. Finished in 7s.

Running unit-session | unit-session.log | unit-session.trs ../test/run_unit.sh --test-name unit-session.la --log-file unit-session.log --trs-file unit-session.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-session.la
Test unit-cursor passed. Finished in 5s.

Running unit-wopi-languages | unit-wopi-languages.log | unit-wopi-languages.trs ../test/run_unit.sh --test-name unit-wopi-languages.la --log-file unit-wopi-languages.log --trs-file unit-wopi-languages.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-languages.la
Test unit-session passed. Finished in 5s.

Running unit-render-shape | unit-render-shape.log | unit-render-shape.trs ../test/run_unit.sh --test-name unit-render-shape.la --log-file unit-render-shape.log --trs-file unit-render-shape.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-render-shape.la
Test unit-wopi-languages passed. Finished in 7s.

Running unit-wopi-versionrestore | unit-wopi-versionrestore.log | unit-wopi-versionrestore.trs ../test/run_unit.sh --test-name unit-wopi-versionrestore.la --log-file unit-wopi-versionrestore.log --trs-file unit-wopi-versionrestore.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-versionrestore.la
Test unit-render-shape passed. Finished in 5s.

Running unit-wopi-async-upload-close | unit-wopi-async-upload-close.log | unit-wopi-async-upload-close.trs ../test/run_unit.sh --test-name unit-wopi-async-upload-close.la --log-file unit-wopi-async-upload-close.log --trs-file unit-wopi-async-upload-close.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-async-upload-close.la
Test unit-wopi-versionrestore passed. Finished in 6s.

Running unit-wopi | unit-wopi.log | unit-wopi.trs ../test/run_unit.sh --test-name unit-wopi.la --log-file unit-wopi.log --trs-file unit-wopi.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi.la
Test unit-wopi-async-upload-close passed. Finished in 7s.

Running unit-render-search-result | unit-render-search-result.log | unit-render-search-result.trs ../test/run_unit.sh --test-name unit-render-search-result.la --log-file unit-render-search-result.log --trs-file unit-render-search-result.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-render-search-result.la
Test unit-render-search-result passed. Finished in 5s.

Running unit-tiff-load | unit-tiff-load.log | unit-tiff-load.trs ../test/run_unit.sh --test-name unit-tiff-load.la --log-file unit-tiff-load.log --trs-file unit-tiff-load.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-tiff-load.la
Test unit-wopi passed. Finished in 7s.

Running unit_wopi_renamefile | unit_wopi_renamefile.log | unit_wopi_renamefile.trs ../test/run_unit.sh --test-name unit_wopi_renamefile.la --log-file unit_wopi_renamefile.log --trs-file unit_wopi_renamefile.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit_wopi_renamefile.la
Test unit-tiff-load passed. Finished in 5s.

Running unit-wopi-async-upload-modifyclose | unit-wopi-async-upload-modifyclose.log | unit-wopi-async-upload-modifyclose.trs ../test/run_unit.sh --test-name unit-wopi-async-upload-modifyclose.la --log-file unit-wopi-async-upload-modifyclose.log --trs-file unit-wopi-async-upload-modifyclose.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-async-upload-modifyclose.la
Test unit_wopi_renamefile passed. Finished in 7s.

Running unit-storage | unit-storage.log | unit-storage.trs ../test/run_unit.sh --test-name unit-storage.la --log-file unit-storage.log --trs-file unit-storage.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-storage.la
Test unit-wopi-async-upload-modifyclose passed. Finished in 6s.

Running unit-wopi-stuck-save | unit-wopi-stuck-save.log | unit-wopi-stuck-save.trs ../test/run_unit.sh --test-name unit-wopi-stuck-save.la --log-file unit-wopi-stuck-save.log --trs-file unit-wopi-stuck-save.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-stuck-save.la
Test unit-storage passed. Finished in 7s.

Running unit-rendering-options | unit-rendering-options.log | unit-rendering-options.trs ../test/run_unit.sh --test-name unit-rendering-options.la --log-file unit-rendering-options.log --trs-file unit-rendering-options.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-rendering-options.la
Test unit-rendering-options passed. Finished in 5s.

Running unit-paste | unit-paste.log | unit-paste.trs ../test/run_unit.sh --test-name unit-paste.la --log-file unit-paste.log --trs-file unit-paste.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-paste.la
Test unit-paste passed. Finished in 4s.

Running unit-large-paste | unit-large-paste.log | unit-large-paste.trs ../test/run_unit.sh --test-name unit-large-paste.la --log-file unit-large-paste.log --trs-file unit-large-paste.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-large-paste.la
Test unit-large-paste passed. Finished in 5s.

Running unit_wopi_watermark | unit_wopi_watermark.log | unit_wopi_watermark.trs ../test/run_unit.sh --test-name unit_wopi_watermark.la --log-file unit_wopi_watermark.log --trs-file unit_wopi_watermark.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit_wopi_watermark.la
Test unit_wopi_watermark passed. Finished in 7s.

Running unit-wopi-crash-modified | unit-wopi-crash-modified.log | unit-wopi-crash-modified.trs ../test/run_unit.sh --test-name unit-wopi-crash-modified.la --log-file unit-wopi-crash-modified.log --trs-file unit-wopi-crash-modified.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-crash-modified.la
Test unit-wopi-crash-modified passed. Finished in 7s.

Running unit-typing | unit-typing.log | unit-typing.trs ../test/run_unit.sh --test-name unit-typing.la --log-file unit-typing.log --trs-file unit-typing.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-typing.la
Test unit-wopi-stuck-save passed. Finished in 34s.

Running unit-wopi-httpredirectloop | unit-wopi-httpredirectloop.log | unit-wopi-httpredirectloop.trs ../test/run_unit.sh --test-name unit-wopi-httpredirectloop.la --log-file unit-wopi-httpredirectloop.log --trs-file unit-wopi-httpredirectloop.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-httpredirectloop.la
Test unit-typing passed. Finished in 4s.

Running unit-wopi-httpredirect | unit-wopi-httpredirect.log | unit-wopi-httpredirect.trs ../test/run_unit.sh --test-name unit-wopi-httpredirect.la --log-file unit-wopi-httpredirect.log --trs-file unit-wopi-httpredirect.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-httpredirect.la
Test unit-wopi-httpredirectloop passed. Finished in 5s.

Running unit-wopi-loadencoded | unit-wopi-loadencoded.log | unit-wopi-loadencoded.trs ../test/run_unit.sh --test-name unit-wopi-loadencoded.la --log-file unit-wopi-loadencoded.log --trs-file unit-wopi-loadencoded.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-loadencoded.la
Test unit-wopi-httpredirect passed. Finished in 6s.

Running unit-load | unit-load.log | unit-load.trs ../test/run_unit.sh --test-name unit-load.la --log-file unit-load.log --trs-file unit-load.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-load.la
Test unit-wopi-loadencoded passed. Finished in 6s.

Running unit-wopi-lock | unit-wopi-lock.log | unit-wopi-lock.trs ../test/run_unit.sh --test-name unit-wopi-lock.la --log-file unit-wopi-lock.log --trs-file unit-wopi-lock.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-lock.la
Test unit-load passed. Finished in 4s.

Running unit-oauth | unit-oauth.log | unit-oauth.trs ../test/run_unit.sh --test-name unit-oauth.la --log-file unit-oauth.log --trs-file unit-oauth.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-oauth.la
Test unit-wopi-lock passed. Finished in 6s.

Running unit-wopi-httpheaders | unit-wopi-httpheaders.log | unit-wopi-httpheaders.trs ../test/run_unit.sh --test-name unit-wopi-httpheaders.la --log-file unit-wopi-httpheaders.log --trs-file unit-wopi-httpheaders.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-httpheaders.la
Test unit-oauth passed. Finished in 7s.

Running unit-wopi-ownertermination | unit-wopi-ownertermination.log | unit-wopi-ownertermination.trs ../test/run_unit.sh --test-name unit-wopi-ownertermination.la --log-file unit-wopi-ownertermination.log --trs-file unit-wopi-ownertermination.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-ownertermination.la
Test unit-wopi-ownertermination passed. Finished in 3s.

Running unit-prefork | unit-prefork.log | unit-prefork.trs ../test/run_unit.sh --test-name unit-prefork.la --log-file unit-prefork.log --trs-file unit-prefork.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-prefork.la
Test unit-wopi-httpheaders passed. Finished in 5s.

Running unit-hosting | unit-hosting.log | unit-hosting.trs ../test/run_unit.sh --test-name unit-hosting.la --log-file unit-hosting.log --trs-file unit-hosting.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-hosting.la
Test unit-hosting passed. Finished in 4s.

Running unit-bad-doc-load | unit-bad-doc-load.log | unit-bad-doc-load.trs ../test/run_unit.sh --test-name unit-bad-doc-load.la --log-file unit-bad-doc-load.log --trs-file unit-bad-doc-load.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-bad-doc-load.la
Test unit-prefork passed. Finished in 5s.

Running unit-tilecache | unit-tilecache.log | unit-tilecache.trs ../test/run_unit.sh --test-name unit-tilecache.la --log-file unit-tilecache.log --trs-file unit-tilecache.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-tilecache.la
Test unit-tilecache passed. Finished in 3s.

Running unit-timeout | unit-timeout.log | unit-timeout.trs ../test/run_unit.sh --test-name unit-timeout.la --log-file unit-timeout.log --trs-file unit-timeout.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-timeout.la
Test unit-bad-doc-load passed. Finished in 4s.

Running unit-base | unit-base.log | unit-base.trs ../test/run_unit.sh --test-name unit-base.la --log-file unit-base.log --trs-file unit-base.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-base.la
Test unit-timeout passed. Finished in 3s.

Running unithttplib | unithttplib.log | unithttplib.trs ../test/run_unit_standalone.sh --test-name unithttplib --log-file unithttplib.log --trs-file unithttplib.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unithttplib
Test unit-base passed. Finished in 3s.
Test unithttplib passed. Finished in 2s.
============================================================================
Testsuite summary for coolwsd 22.05.3.1
============================================================================
# TOTAL: 52
# PASS:  52
# SKIP:  0
# XFAIL: 0
# FAIL:  0
# XPASS: 0
# ERROR: 0
============================================================================
make[3]: Leaving directory '/home/ash/prj/lo/online/test'
make[2]: Leaving directory '/home/ash/prj/lo/online/test'
make[1]: Leaving directory '/home/ash/prj/lo/online/test'
Making check in cypress_test
make[1]: Entering directory '/home/ash/prj/lo/online/cypress_test'
make  check-local
make[2]: Entering directory '/home/ash/prj/lo/online/cypress_test'
make[2]: Nothing to be done for 'check-local'.
make[2]: Leaving directory '/home/ash/prj/lo/online/cypress_test'
make[1]: Leaving directory '/home/ash/prj/lo/online/cypress_test'

real	4m10.393s
user	3m53.228s
sys	0m47.911s

real	4m10.396s
user	3m53.230s
sys	0m47.912s

>>> 09-20:30:09 Run #4: build -j2 check

commit 2d795237cc301afc8f54f849ac765b6ab825f391
Author: Ashod Nakashian <ashod.nakashian@collabora.co.uk>

    wsd: test: killpoco for UnitTyping
Making check in .
make[1]: Entering directory '/home/ash/prj/lo/online'
sudo /bin/setcap cap_fowner,cap_chown,cap_mknod,cap_sys_chroot=ep coolforkit && sudo /bin/setcap cap_sys_admin=ep coolmount
make[1]: Leaving directory '/home/ash/prj/lo/online'
Making check in browser
make[1]: Entering directory '/home/ash/prj/lo/online/browser'
make  check-am
make[2]: Entering directory '/home/ash/prj/lo/online/browser'
build cool completed
make  check-local
make[3]: Entering directory '/home/ash/prj/lo/online/browser'
Running mocha tests...
Mocha tests finished successfully. Results in /home/ash/prj/lo/online/browser/mocha.log
make[3]: Leaving directory '/home/ash/prj/lo/online/browser'
make[2]: Leaving directory '/home/ash/prj/lo/online/browser'
make[1]: Leaving directory '/home/ash/prj/lo/online/browser'
Making check in test
make[1]: Entering directory '/home/ash/prj/lo/online/test'

Running build-time unit tests.  For more thorough testing, please run 'make check'.
Test output is in /home/ash/prj/lo/online/test/test.log and is displayed on failure.

Done test all-local
Cleaning up...

Logging at trace level to file: /tmp/coolwsd.log
make  fakesockettest
make[2]: Entering directory '/home/ash/prj/lo/online/test'
make[2]: 'fakesockettest' is up to date.
make[2]: Leaving directory '/home/ash/prj/lo/online/test'
make  check-TESTS check-local
make[2]: Entering directory '/home/ash/prj/lo/online/test'
Cleaning up...

Logging at trace level to file: /tmp/coolwsd.log
FakeSocketTest::testBasic. : OK

Done test check-local
make[3]: Entering directory '/home/ash/prj/lo/online/test'

Running unit-wopi-async-slow | unit-wopi-async-slow.log | unit-wopi-async-slow.trs ../test/run_unit.sh --test-name unit-wopi-async-slow.la --log-file unit-wopi-async-slow.log --trs-file unit-wopi-async-slow.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-async-slow.la

Running unit-tiletest | unit-tiletest.log | unit-tiletest.trs ../test/run_unit.sh --test-name unit-tiletest.la --log-file unit-tiletest.log --trs-file unit-tiletest.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-tiletest.la
Test unit-wopi-async-slow passed. Finished in 5s.

Running unit-each-view | unit-each-view.log | unit-each-view.trs ../test/run_unit.sh --test-name unit-each-view.la --log-file unit-each-view.log --trs-file unit-each-view.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-each-view.la
Test unit-each-view passed. Finished in 9s.

Running unit-httpws | unit-httpws.log | unit-httpws.trs ../test/run_unit.sh --test-name unit-httpws.la --log-file unit-httpws.log --trs-file unit-httpws.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-httpws.la
Test unit-httpws passed. Finished in 32s.

Running unit-insert-delete | unit-insert-delete.log | unit-insert-delete.trs ../test/run_unit.sh --test-name unit-insert-delete.la --log-file unit-insert-delete.log --trs-file unit-insert-delete.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-insert-delete.la
Test unit-tiletest passed. Finished in 55s.

Running unit-uno-command | unit-uno-command.log | unit-uno-command.trs ../test/run_unit.sh --test-name unit-uno-command.la --log-file unit-uno-command.log --trs-file unit-uno-command.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-uno-command.la
Test unit-uno-command passed. Finished in 8s.

Running unit-wopi-fail-upload | unit-wopi-fail-upload.log | unit-wopi-fail-upload.trs ../test/run_unit.sh --test-name unit-wopi-fail-upload.la --log-file unit-wopi-fail-upload.log --trs-file unit-wopi-fail-upload.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-fail-upload.la
Test unit-wopi-fail-upload passed. Finished in 18s.

Running unit-wopi-documentconflict | unit-wopi-documentconflict.log | unit-wopi-documentconflict.trs ../test/run_unit.sh --test-name unit-wopi-documentconflict.la --log-file unit-wopi-documentconflict.log --trs-file unit-wopi-documentconflict.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-documentconflict.la
Test unit-wopi-documentconflict passed. Finished in 17s.

Running unit-load-torture | unit-load-torture.log | unit-load-torture.trs ../test/run_unit.sh --test-name unit-load-torture.la --log-file unit-load-torture.log --trs-file unit-load-torture.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-load-torture.la
Test unit-insert-delete passed. Finished in 57s.

Running unit-wopi-save-on-exit | unit-wopi-save-on-exit.log | unit-wopi-save-on-exit.trs ../test/run_unit.sh --test-name unit-wopi-save-on-exit.la --log-file unit-wopi-save-on-exit.log --trs-file unit-wopi-save-on-exit.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-save-on-exit.la
Test unit-load-torture passed. Finished in 8s.

Running unit-crash | unit-crash.log | unit-crash.trs ../test/run_unit.sh --test-name unit-crash.la --log-file unit-crash.log --trs-file unit-crash.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-crash.la
Test unit-crash passed. Finished in 14s.
Test unit-wopi-save-on-exit passed. Finished in 17s.

Running unit-integration | unit-integration.log | unit-integration.trs ../test/run_unit.sh --test-name unit-integration.la --log-file unit-integration.log --trs-file unit-integration.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-integration.la

Running unit-calc | unit-calc.log | unit-calc.trs ../test/run_unit.sh --test-name unit-calc.la --log-file unit-calc.log --trs-file unit-calc.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-calc.la
Test unit-calc passed. Finished in 6s.

Running unit-wopi-fileurl | unit-wopi-fileurl.log | unit-wopi-fileurl.trs ../test/run_unit.sh --test-name unit-wopi-fileurl.la --log-file unit-wopi-fileurl.log --trs-file unit-wopi-fileurl.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-fileurl.la
Test unit-integration passed. Finished in 7s.

Running unit-copy-paste | unit-copy-paste.log | unit-copy-paste.trs ../test/run_unit.sh --test-name unit-copy-paste.la --log-file unit-copy-paste.log --trs-file unit-copy-paste.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-copy-paste.la
Test unit-copy-paste passed. Finished in 8s.

Running unit-http | unit-http.log | unit-http.trs ../test/run_unit.sh --test-name unit-http.la --log-file unit-http.log --trs-file unit-http.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-http.la
Test unit-wopi-fileurl passed. Finished in 9s.

Running unit-wopi-async-upload-modify | unit-wopi-async-upload-modify.log | unit-wopi-async-upload-modify.trs ../test/run_unit.sh --test-name unit-wopi-async-upload-modify.la --log-file unit-wopi-async-upload-modify.log --trs-file unit-wopi-async-upload-modify.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-async-upload-modify.la
Test unit-http passed. Finished in 5s.

Running unit-wopi-temp | unit-wopi-temp.log | unit-wopi-temp.trs ../test/run_unit.sh --test-name unit-wopi-temp.la --log-file unit-wopi-temp.log --trs-file unit-wopi-temp.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-temp.la
Test unit-wopi-async-upload-modify passed. Finished in 8s.

Running unit-cursor | unit-cursor.log | unit-cursor.trs ../test/run_unit.sh --test-name unit-cursor.la --log-file unit-cursor.log --trs-file unit-cursor.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-cursor.la
Test unit-wopi-temp passed. Finished in 7s.

Running unit-session | unit-session.log | unit-session.trs ../test/run_unit.sh --test-name unit-session.la --log-file unit-session.log --trs-file unit-session.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-session.la
Test unit-cursor passed. Finished in 5s.

Running unit-wopi-languages | unit-wopi-languages.log | unit-wopi-languages.trs ../test/run_unit.sh --test-name unit-wopi-languages.la --log-file unit-wopi-languages.log --trs-file unit-wopi-languages.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-languages.la
Test unit-session passed. Finished in 5s.

Running unit-render-shape | unit-render-shape.log | unit-render-shape.trs ../test/run_unit.sh --test-name unit-render-shape.la --log-file unit-render-shape.log --trs-file unit-render-shape.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-render-shape.la
Test unit-wopi-languages passed. Finished in 7s.

Running unit-wopi-versionrestore | unit-wopi-versionrestore.log | unit-wopi-versionrestore.trs ../test/run_unit.sh --test-name unit-wopi-versionrestore.la --log-file unit-wopi-versionrestore.log --trs-file unit-wopi-versionrestore.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-versionrestore.la
Test unit-render-shape passed. Finished in 5s.

Running unit-wopi-async-upload-close | unit-wopi-async-upload-close.log | unit-wopi-async-upload-close.trs ../test/run_unit.sh --test-name unit-wopi-async-upload-close.la --log-file unit-wopi-async-upload-close.log --trs-file unit-wopi-async-upload-close.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-async-upload-close.la
Test unit-wopi-versionrestore passed. Finished in 6s.

Running unit-wopi | unit-wopi.log | unit-wopi.trs ../test/run_unit.sh --test-name unit-wopi.la --log-file unit-wopi.log --trs-file unit-wopi.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi.la
Test unit-wopi-async-upload-close passed. Finished in 8s.

Running unit-render-search-result | unit-render-search-result.log | unit-render-search-result.trs ../test/run_unit.sh --test-name unit-render-search-result.la --log-file unit-render-search-result.log --trs-file unit-render-search-result.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-render-search-result.la
Test unit-wopi passed. Finished in 7s.

Running unit-tiff-load | unit-tiff-load.log | unit-tiff-load.trs ../test/run_unit.sh --test-name unit-tiff-load.la --log-file unit-tiff-load.log --trs-file unit-tiff-load.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-tiff-load.la
Test unit-render-search-result passed. Finished in 4s.

Running unit_wopi_renamefile | unit_wopi_renamefile.log | unit_wopi_renamefile.trs ../test/run_unit.sh --test-name unit_wopi_renamefile.la --log-file unit_wopi_renamefile.log --trs-file unit_wopi_renamefile.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit_wopi_renamefile.la
Test unit-tiff-load passed. Finished in 5s.

Running unit-wopi-async-upload-modifyclose | unit-wopi-async-upload-modifyclose.log | unit-wopi-async-upload-modifyclose.trs ../test/run_unit.sh --test-name unit-wopi-async-upload-modifyclose.la --log-file unit-wopi-async-upload-modifyclose.log --trs-file unit-wopi-async-upload-modifyclose.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-async-upload-modifyclose.la
Test unit_wopi_renamefile passed. Finished in 7s.

Running unit-storage | unit-storage.log | unit-storage.trs ../test/run_unit.sh --test-name unit-storage.la --log-file unit-storage.log --trs-file unit-storage.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-storage.la
Test unit-wopi-async-upload-modifyclose passed. Finished in 7s.

Running unit-wopi-stuck-save | unit-wopi-stuck-save.log | unit-wopi-stuck-save.trs ../test/run_unit.sh --test-name unit-wopi-stuck-save.la --log-file unit-wopi-stuck-save.log --trs-file unit-wopi-stuck-save.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-stuck-save.la
Test unit-storage passed. Finished in 8s.

Running unit-rendering-options | unit-rendering-options.log | unit-rendering-options.trs ../test/run_unit.sh --test-name unit-rendering-options.la --log-file unit-rendering-options.log --trs-file unit-rendering-options.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-rendering-options.la
Test unit-rendering-options passed. Finished in 4s.

Running unit-paste | unit-paste.log | unit-paste.trs ../test/run_unit.sh --test-name unit-paste.la --log-file unit-paste.log --trs-file unit-paste.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-paste.la
Test unit-paste passed. Finished in 5s.

Running unit-large-paste | unit-large-paste.log | unit-large-paste.trs ../test/run_unit.sh --test-name unit-large-paste.la --log-file unit-large-paste.log --trs-file unit-large-paste.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-large-paste.la
Test unit-large-paste passed. Finished in 4s.

Running unit_wopi_watermark | unit_wopi_watermark.log | unit_wopi_watermark.trs ../test/run_unit.sh --test-name unit_wopi_watermark.la --log-file unit_wopi_watermark.log --trs-file unit_wopi_watermark.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit_wopi_watermark.la
Test unit_wopi_watermark passed. Finished in 7s.

Running unit-wopi-crash-modified | unit-wopi-crash-modified.log | unit-wopi-crash-modified.trs ../test/run_unit.sh --test-name unit-wopi-crash-modified.la --log-file unit-wopi-crash-modified.log --trs-file unit-wopi-crash-modified.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-crash-modified.la
Test unit-wopi-crash-modified passed. Finished in 7s.

Running unit-typing | unit-typing.log | unit-typing.trs ../test/run_unit.sh --test-name unit-typing.la --log-file unit-typing.log --trs-file unit-typing.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-typing.la
Test unit-wopi-stuck-save passed. Finished in 34s.

Running unit-wopi-httpredirectloop | unit-wopi-httpredirectloop.log | unit-wopi-httpredirectloop.trs ../test/run_unit.sh --test-name unit-wopi-httpredirectloop.la --log-file unit-wopi-httpredirectloop.log --trs-file unit-wopi-httpredirectloop.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-httpredirectloop.la
Test unit-typing passed. Finished in 4s.

Running unit-wopi-httpredirect | unit-wopi-httpredirect.log | unit-wopi-httpredirect.trs ../test/run_unit.sh --test-name unit-wopi-httpredirect.la --log-file unit-wopi-httpredirect.log --trs-file unit-wopi-httpredirect.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-httpredirect.la
Test unit-wopi-httpredirectloop passed. Finished in 6s.

Running unit-wopi-loadencoded | unit-wopi-loadencoded.log | unit-wopi-loadencoded.trs ../test/run_unit.sh --test-name unit-wopi-loadencoded.la --log-file unit-wopi-loadencoded.log --trs-file unit-wopi-loadencoded.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-loadencoded.la
Test unit-wopi-httpredirect passed. Finished in 6s.

Running unit-load | unit-load.log | unit-load.trs ../test/run_unit.sh --test-name unit-load.la --log-file unit-load.log --trs-file unit-load.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-load.la
Test unit-load passed. Finished in 4s.
Test unit-wopi-loadencoded passed. Finished in 5s.

Running unit-wopi-lock | unit-wopi-lock.log | unit-wopi-lock.trs ../test/run_unit.sh --test-name unit-wopi-lock.la --log-file unit-wopi-lock.log --trs-file unit-wopi-lock.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-lock.la

Running unit-oauth | unit-oauth.log | unit-oauth.trs ../test/run_unit.sh --test-name unit-oauth.la --log-file unit-oauth.log --trs-file unit-oauth.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-oauth.la
Test unit-wopi-lock passed. Finished in 6s.

Running unit-wopi-httpheaders | unit-wopi-httpheaders.log | unit-wopi-httpheaders.trs ../test/run_unit.sh --test-name unit-wopi-httpheaders.la --log-file unit-wopi-httpheaders.log --trs-file unit-wopi-httpheaders.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-httpheaders.la
Test unit-oauth passed. Finished in 6s.

Running unit-wopi-ownertermination | unit-wopi-ownertermination.log | unit-wopi-ownertermination.trs ../test/run_unit.sh --test-name unit-wopi-ownertermination.la --log-file unit-wopi-ownertermination.log --trs-file unit-wopi-ownertermination.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-ownertermination.la
Test unit-wopi-ownertermination passed. Finished in 4s.

Running unit-prefork | unit-prefork.log | unit-prefork.trs ../test/run_unit.sh --test-name unit-prefork.la --log-file unit-prefork.log --trs-file unit-prefork.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-prefork.la
Test unit-wopi-httpheaders passed. Finished in 6s.

Running unit-hosting | unit-hosting.log | unit-hosting.trs ../test/run_unit.sh --test-name unit-hosting.la --log-file unit-hosting.log --trs-file unit-hosting.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-hosting.la
Test unit-prefork passed. Finished in 5s.

Running unit-bad-doc-load | unit-bad-doc-load.log | unit-bad-doc-load.trs ../test/run_unit.sh --test-name unit-bad-doc-load.la --log-file unit-bad-doc-load.log --trs-file unit-bad-doc-load.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-bad-doc-load.la
Test unit-hosting passed. Finished in 3s.

Running unit-tilecache | unit-tilecache.log | unit-tilecache.trs ../test/run_unit.sh --test-name unit-tilecache.la --log-file unit-tilecache.log --trs-file unit-tilecache.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-tilecache.la
Test unit-tilecache passed. Finished in 3s.

Running unit-timeout | unit-timeout.log | unit-timeout.trs ../test/run_unit.sh --test-name unit-timeout.la --log-file unit-timeout.log --trs-file unit-timeout.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-timeout.la
Test unit-bad-doc-load passed. Finished in 4s.

Running unit-base | unit-base.log | unit-base.trs ../test/run_unit.sh --test-name unit-base.la --log-file unit-base.log --trs-file unit-base.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-base.la
Test unit-timeout passed. Finished in 3s.

Running unithttplib | unithttplib.log | unithttplib.trs ../test/run_unit_standalone.sh --test-name unithttplib --log-file unithttplib.log --trs-file unithttplib.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unithttplib
Test unit-base passed. Finished in 3s.
Test unithttplib passed. Finished in 3s.
============================================================================
Testsuite summary for coolwsd 22.05.3.1
============================================================================
# TOTAL: 52
# PASS:  52
# SKIP:  0
# XFAIL: 0
# FAIL:  0
# XPASS: 0
# ERROR: 0
============================================================================
make[3]: Leaving directory '/home/ash/prj/lo/online/test'
make[2]: Leaving directory '/home/ash/prj/lo/online/test'
make[1]: Leaving directory '/home/ash/prj/lo/online/test'
Making check in cypress_test
make[1]: Entering directory '/home/ash/prj/lo/online/cypress_test'
make  check-local
make[2]: Entering directory '/home/ash/prj/lo/online/cypress_test'
make[2]: Nothing to be done for 'check-local'.
make[2]: Leaving directory '/home/ash/prj/lo/online/cypress_test'
make[1]: Leaving directory '/home/ash/prj/lo/online/cypress_test'

real	4m13.362s
user	3m53.716s
sys	0m48.854s

real	4m13.365s
user	3m53.717s
sys	0m48.857s

>>> 09-20:34:22 Run #5: build -j2 check

commit 2d795237cc301afc8f54f849ac765b6ab825f391
Author: Ashod Nakashian <ashod.nakashian@collabora.co.uk>

    wsd: test: killpoco for UnitTyping
Making check in .
make[1]: Entering directory '/home/ash/prj/lo/online'
sudo /bin/setcap cap_fowner,cap_chown,cap_mknod,cap_sys_chroot=ep coolforkit && sudo /bin/setcap cap_sys_admin=ep coolmount
make[1]: Leaving directory '/home/ash/prj/lo/online'
Making check in browser
make[1]: Entering directory '/home/ash/prj/lo/online/browser'
make  check-am
make[2]: Entering directory '/home/ash/prj/lo/online/browser'
build cool completed
make  check-local
make[3]: Entering directory '/home/ash/prj/lo/online/browser'
Running mocha tests...
Mocha tests finished successfully. Results in /home/ash/prj/lo/online/browser/mocha.log
make[3]: Leaving directory '/home/ash/prj/lo/online/browser'
make[2]: Leaving directory '/home/ash/prj/lo/online/browser'
make[1]: Leaving directory '/home/ash/prj/lo/online/browser'
Making check in test
make[1]: Entering directory '/home/ash/prj/lo/online/test'

Running build-time unit tests.  For more thorough testing, please run 'make check'.
Test output is in /home/ash/prj/lo/online/test/test.log and is displayed on failure.

Done test all-local
Cleaning up...

Logging at trace level to file: /tmp/coolwsd.log
make  fakesockettest
make[2]: Entering directory '/home/ash/prj/lo/online/test'
make[2]: 'fakesockettest' is up to date.
make[2]: Leaving directory '/home/ash/prj/lo/online/test'
make  check-TESTS check-local
make[2]: Entering directory '/home/ash/prj/lo/online/test'
Cleaning up...

Logging at trace level to file: /tmp/coolwsd.log
FakeSocketTest::testBasic. : OK

Done test check-local
make[3]: Entering directory '/home/ash/prj/lo/online/test'

Running unit-wopi-async-slow | unit-wopi-async-slow.log | unit-wopi-async-slow.trs ../test/run_unit.sh --test-name unit-wopi-async-slow.la --log-file unit-wopi-async-slow.log --trs-file unit-wopi-async-slow.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-async-slow.la

Running unit-tiletest | unit-tiletest.log | unit-tiletest.trs ../test/run_unit.sh --test-name unit-tiletest.la --log-file unit-tiletest.log --trs-file unit-tiletest.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-tiletest.la
Test unit-wopi-async-slow passed. Finished in 5s.

Running unit-each-view | unit-each-view.log | unit-each-view.trs ../test/run_unit.sh --test-name unit-each-view.la --log-file unit-each-view.log --trs-file unit-each-view.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-each-view.la
Test unit-each-view passed. Finished in 10s.

Running unit-httpws | unit-httpws.log | unit-httpws.trs ../test/run_unit.sh --test-name unit-httpws.la --log-file unit-httpws.log --trs-file unit-httpws.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-httpws.la
Test unit-httpws passed. Finished in 30s.

Running unit-insert-delete | unit-insert-delete.log | unit-insert-delete.trs ../test/run_unit.sh --test-name unit-insert-delete.la --log-file unit-insert-delete.log --trs-file unit-insert-delete.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-insert-delete.la
Test unit-tiletest passed. Finished in 57s.

Running unit-uno-command | unit-uno-command.log | unit-uno-command.trs ../test/run_unit.sh --test-name unit-uno-command.la --log-file unit-uno-command.log --trs-file unit-uno-command.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-uno-command.la
Test unit-uno-command passed. Finished in 7s.

Running unit-wopi-fail-upload | unit-wopi-fail-upload.log | unit-wopi-fail-upload.trs ../test/run_unit.sh --test-name unit-wopi-fail-upload.la --log-file unit-wopi-fail-upload.log --trs-file unit-wopi-fail-upload.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-fail-upload.la
Test unit-wopi-fail-upload passed. Finished in 19s.

Running unit-wopi-documentconflict | unit-wopi-documentconflict.log | unit-wopi-documentconflict.trs ../test/run_unit.sh --test-name unit-wopi-documentconflict.la --log-file unit-wopi-documentconflict.log --trs-file unit-wopi-documentconflict.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-documentconflict.la
Test unit-wopi-documentconflict passed. Finished in 16s.

Running unit-load-torture | unit-load-torture.log | unit-load-torture.trs ../test/run_unit.sh --test-name unit-load-torture.la --log-file unit-load-torture.log --trs-file unit-load-torture.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-load-torture.la
Test unit-insert-delete passed. Finished in 57s.

Running unit-wopi-save-on-exit | unit-wopi-save-on-exit.log | unit-wopi-save-on-exit.trs ../test/run_unit.sh --test-name unit-wopi-save-on-exit.la --log-file unit-wopi-save-on-exit.log --trs-file unit-wopi-save-on-exit.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-save-on-exit.la
Test unit-load-torture passed. Finished in 8s.

Running unit-crash | unit-crash.log | unit-crash.trs ../test/run_unit.sh --test-name unit-crash.la --log-file unit-crash.log --trs-file unit-crash.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-crash.la
Test unit-wopi-save-on-exit passed. Finished in 17s.

Running unit-integration | unit-integration.log | unit-integration.trs ../test/run_unit.sh --test-name unit-integration.la --log-file unit-integration.log --trs-file unit-integration.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-integration.la
Test unit-crash passed. Finished in 13s.

Running unit-calc | unit-calc.log | unit-calc.trs ../test/run_unit.sh --test-name unit-calc.la --log-file unit-calc.log --trs-file unit-calc.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-calc.la
Test unit-calc passed. Finished in 6s.

Running unit-wopi-fileurl | unit-wopi-fileurl.log | unit-wopi-fileurl.trs ../test/run_unit.sh --test-name unit-wopi-fileurl.la --log-file unit-wopi-fileurl.log --trs-file unit-wopi-fileurl.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-fileurl.la
Test unit-integration passed. Finished in 8s.

Running unit-copy-paste | unit-copy-paste.log | unit-copy-paste.trs ../test/run_unit.sh --test-name unit-copy-paste.la --log-file unit-copy-paste.log --trs-file unit-copy-paste.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-copy-paste.la
Test unit-copy-paste passed. Finished in 7s.

Running unit-http | unit-http.log | unit-http.trs ../test/run_unit.sh --test-name unit-http.la --log-file unit-http.log --trs-file unit-http.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-http.la
Test unit-wopi-fileurl passed. Finished in 9s.

Running unit-wopi-async-upload-modify | unit-wopi-async-upload-modify.log | unit-wopi-async-upload-modify.trs ../test/run_unit.sh --test-name unit-wopi-async-upload-modify.la --log-file unit-wopi-async-upload-modify.log --trs-file unit-wopi-async-upload-modify.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-async-upload-modify.la
Test unit-http passed. Finished in 5s.

Running unit-wopi-temp | unit-wopi-temp.log | unit-wopi-temp.trs ../test/run_unit.sh --test-name unit-wopi-temp.la --log-file unit-wopi-temp.log --trs-file unit-wopi-temp.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-temp.la
Test unit-wopi-async-upload-modify passed. Finished in 8s.

Running unit-cursor | unit-cursor.log | unit-cursor.trs ../test/run_unit.sh --test-name unit-cursor.la --log-file unit-cursor.log --trs-file unit-cursor.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-cursor.la
Test unit-wopi-temp passed. Finished in 7s.

Running unit-session | unit-session.log | unit-session.trs ../test/run_unit.sh --test-name unit-session.la --log-file unit-session.log --trs-file unit-session.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-session.la
Test unit-cursor passed. Finished in 5s.

Running unit-wopi-languages | unit-wopi-languages.log | unit-wopi-languages.trs ../test/run_unit.sh --test-name unit-wopi-languages.la --log-file unit-wopi-languages.log --trs-file unit-wopi-languages.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-languages.la
Test unit-session passed. Finished in 5s.

Running unit-render-shape | unit-render-shape.log | unit-render-shape.trs ../test/run_unit.sh --test-name unit-render-shape.la --log-file unit-render-shape.log --trs-file unit-render-shape.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-render-shape.la
Test unit-wopi-languages passed. Finished in 7s.

Running unit-wopi-versionrestore | unit-wopi-versionrestore.log | unit-wopi-versionrestore.trs ../test/run_unit.sh --test-name unit-wopi-versionrestore.la --log-file unit-wopi-versionrestore.log --trs-file unit-wopi-versionrestore.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-versionrestore.la
Test unit-render-shape passed. Finished in 5s.

Running unit-wopi-async-upload-close | unit-wopi-async-upload-close.log | unit-wopi-async-upload-close.trs ../test/run_unit.sh --test-name unit-wopi-async-upload-close.la --log-file unit-wopi-async-upload-close.log --trs-file unit-wopi-async-upload-close.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-async-upload-close.la
Test unit-wopi-versionrestore passed. Finished in 6s.

Running unit-wopi | unit-wopi.log | unit-wopi.trs ../test/run_unit.sh --test-name unit-wopi.la --log-file unit-wopi.log --trs-file unit-wopi.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi.la
Test unit-wopi-async-upload-close passed. Finished in 8s.

Running unit-render-search-result | unit-render-search-result.log | unit-render-search-result.trs ../test/run_unit.sh --test-name unit-render-search-result.la --log-file unit-render-search-result.log --trs-file unit-render-search-result.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-render-search-result.la
Test unit-wopi passed. Finished in 7s.

Running unit-tiff-load | unit-tiff-load.log | unit-tiff-load.trs ../test/run_unit.sh --test-name unit-tiff-load.la --log-file unit-tiff-load.log --trs-file unit-tiff-load.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-tiff-load.la
Test unit-render-search-result passed. Finished in 5s.

Running unit_wopi_renamefile | unit_wopi_renamefile.log | unit_wopi_renamefile.trs ../test/run_unit.sh --test-name unit_wopi_renamefile.la --log-file unit_wopi_renamefile.log --trs-file unit_wopi_renamefile.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit_wopi_renamefile.la
Test unit-tiff-load passed. Finished in 5s.

Running unit-wopi-async-upload-modifyclose | unit-wopi-async-upload-modifyclose.log | unit-wopi-async-upload-modifyclose.trs ../test/run_unit.sh --test-name unit-wopi-async-upload-modifyclose.la --log-file unit-wopi-async-upload-modifyclose.log --trs-file unit-wopi-async-upload-modifyclose.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-async-upload-modifyclose.la
Test unit_wopi_renamefile passed. Finished in 6s.

Running unit-storage | unit-storage.log | unit-storage.trs ../test/run_unit.sh --test-name unit-storage.la --log-file unit-storage.log --trs-file unit-storage.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-storage.la
Test unit-wopi-async-upload-modifyclose passed. Finished in 6s.

Running unit-wopi-stuck-save | unit-wopi-stuck-save.log | unit-wopi-stuck-save.trs ../test/run_unit.sh --test-name unit-wopi-stuck-save.la --log-file unit-wopi-stuck-save.log --trs-file unit-wopi-stuck-save.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-stuck-save.la
Test unit-storage passed. Finished in 8s.

Running unit-rendering-options | unit-rendering-options.log | unit-rendering-options.trs ../test/run_unit.sh --test-name unit-rendering-options.la --log-file unit-rendering-options.log --trs-file unit-rendering-options.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-rendering-options.la
Test unit-rendering-options passed. Finished in 4s.

Running unit-paste | unit-paste.log | unit-paste.trs ../test/run_unit.sh --test-name unit-paste.la --log-file unit-paste.log --trs-file unit-paste.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-paste.la
Test unit-paste passed. Finished in 5s.

Running unit-large-paste | unit-large-paste.log | unit-large-paste.trs ../test/run_unit.sh --test-name unit-large-paste.la --log-file unit-large-paste.log --trs-file unit-large-paste.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-large-paste.la
Test unit-large-paste passed. Finished in 4s.

Running unit_wopi_watermark | unit_wopi_watermark.log | unit_wopi_watermark.trs ../test/run_unit.sh --test-name unit_wopi_watermark.la --log-file unit_wopi_watermark.log --trs-file unit_wopi_watermark.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit_wopi_watermark.la
Test unit_wopi_watermark passed. Finished in 7s.

Running unit-wopi-crash-modified | unit-wopi-crash-modified.log | unit-wopi-crash-modified.trs ../test/run_unit.sh --test-name unit-wopi-crash-modified.la --log-file unit-wopi-crash-modified.log --trs-file unit-wopi-crash-modified.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-crash-modified.la
Test unit-wopi-crash-modified passed. Finished in 7s.

Running unit-typing | unit-typing.log | unit-typing.trs ../test/run_unit.sh --test-name unit-typing.la --log-file unit-typing.log --trs-file unit-typing.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-typing.la
Test unit-wopi-stuck-save passed. Finished in 34s.

Running unit-wopi-httpredirectloop | unit-wopi-httpredirectloop.log | unit-wopi-httpredirectloop.trs ../test/run_unit.sh --test-name unit-wopi-httpredirectloop.la --log-file unit-wopi-httpredirectloop.log --trs-file unit-wopi-httpredirectloop.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-httpredirectloop.la
Test unit-typing passed. Finished in 4s.

Running unit-wopi-httpredirect | unit-wopi-httpredirect.log | unit-wopi-httpredirect.trs ../test/run_unit.sh --test-name unit-wopi-httpredirect.la --log-file unit-wopi-httpredirect.log --trs-file unit-wopi-httpredirect.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-httpredirect.la
Test unit-wopi-httpredirectloop passed. Finished in 5s.

Running unit-wopi-loadencoded | unit-wopi-loadencoded.log | unit-wopi-loadencoded.trs ../test/run_unit.sh --test-name unit-wopi-loadencoded.la --log-file unit-wopi-loadencoded.log --trs-file unit-wopi-loadencoded.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-loadencoded.la
Test unit-wopi-httpredirect passed. Finished in 5s.

Running unit-load | unit-load.log | unit-load.trs ../test/run_unit.sh --test-name unit-load.la --log-file unit-load.log --trs-file unit-load.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-load.la
Test unit-load passed. Finished in 5s.

Running unit-wopi-lock | unit-wopi-lock.log | unit-wopi-lock.trs ../test/run_unit.sh --test-name unit-wopi-lock.la --log-file unit-wopi-lock.log --trs-file unit-wopi-lock.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-lock.la
Test unit-wopi-loadencoded passed. Finished in 6s.

Running unit-oauth | unit-oauth.log | unit-oauth.trs ../test/run_unit.sh --test-name unit-oauth.la --log-file unit-oauth.log --trs-file unit-oauth.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-oauth.la
Test unit-wopi-lock passed. Finished in 5s.

Running unit-wopi-httpheaders | unit-wopi-httpheaders.log | unit-wopi-httpheaders.trs ../test/run_unit.sh --test-name unit-wopi-httpheaders.la --log-file unit-wopi-httpheaders.log --trs-file unit-wopi-httpheaders.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-httpheaders.la
Test unit-oauth passed. Finished in 7s.

Running unit-wopi-ownertermination | unit-wopi-ownertermination.log | unit-wopi-ownertermination.trs ../test/run_unit.sh --test-name unit-wopi-ownertermination.la --log-file unit-wopi-ownertermination.log --trs-file unit-wopi-ownertermination.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-ownertermination.la
Test unit-wopi-ownertermination passed. Finished in 3s.

Running unit-prefork | unit-prefork.log | unit-prefork.trs ../test/run_unit.sh --test-name unit-prefork.la --log-file unit-prefork.log --trs-file unit-prefork.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-prefork.la
Test unit-wopi-httpheaders passed. Finished in 6s.

Running unit-hosting | unit-hosting.log | unit-hosting.trs ../test/run_unit.sh --test-name unit-hosting.la --log-file unit-hosting.log --trs-file unit-hosting.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-hosting.la
Test unit-hosting passed. Finished in 3s.

Running unit-bad-doc-load | unit-bad-doc-load.log | unit-bad-doc-load.trs ../test/run_unit.sh --test-name unit-bad-doc-load.la --log-file unit-bad-doc-load.log --trs-file unit-bad-doc-load.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-bad-doc-load.la
Test unit-prefork passed. Finished in 5s.

Running unit-tilecache | unit-tilecache.log | unit-tilecache.trs ../test/run_unit.sh --test-name unit-tilecache.la --log-file unit-tilecache.log --trs-file unit-tilecache.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-tilecache.la
Test unit-tilecache passed. Finished in 3s.

Running unit-timeout | unit-timeout.log | unit-timeout.trs ../test/run_unit.sh --test-name unit-timeout.la --log-file unit-timeout.log --trs-file unit-timeout.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-timeout.la
Test unit-bad-doc-load passed. Finished in 5s.

Running unit-base | unit-base.log | unit-base.trs ../test/run_unit.sh --test-name unit-base.la --log-file unit-base.log --trs-file unit-base.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-base.la
Test unit-timeout passed. Finished in 3s.

Running unithttplib | unithttplib.log | unithttplib.trs ../test/run_unit_standalone.sh --test-name unithttplib --log-file unithttplib.log --trs-file unithttplib.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unithttplib
Test unit-base passed. Finished in 3s.
Test unithttplib passed. Finished in 2s.
============================================================================
Testsuite summary for coolwsd 22.05.3.1
============================================================================
# TOTAL: 52
# PASS:  52
# SKIP:  0
# XFAIL: 0
# FAIL:  0
# XPASS: 0
# ERROR: 0
============================================================================
make[3]: Leaving directory '/home/ash/prj/lo/online/test'
make[2]: Leaving directory '/home/ash/prj/lo/online/test'
make[1]: Leaving directory '/home/ash/prj/lo/online/test'
Making check in cypress_test
make[1]: Entering directory '/home/ash/prj/lo/online/cypress_test'
make  check-local
make[2]: Entering directory '/home/ash/prj/lo/online/cypress_test'
make[2]: Nothing to be done for 'check-local'.
make[2]: Leaving directory '/home/ash/prj/lo/online/cypress_test'
make[1]: Leaving directory '/home/ash/prj/lo/online/cypress_test'

real	4m11.490s
user	3m54.921s
sys	0m49.312s

real	4m11.493s
user	3m54.923s
sys	0m49.313s

>>> 09-20:38:34 Run #6: build -j2 check

commit 2d795237cc301afc8f54f849ac765b6ab825f391
Author: Ashod Nakashian <ashod.nakashian@collabora.co.uk>

    wsd: test: killpoco for UnitTyping
Making check in .
make[1]: Entering directory '/home/ash/prj/lo/online'
sudo /bin/setcap cap_fowner,cap_chown,cap_mknod,cap_sys_chroot=ep coolforkit && sudo /bin/setcap cap_sys_admin=ep coolmount
make[1]: Leaving directory '/home/ash/prj/lo/online'
Making check in browser
make[1]: Entering directory '/home/ash/prj/lo/online/browser'
make  check-am
make[2]: Entering directory '/home/ash/prj/lo/online/browser'
build cool completed
make  check-local
make[3]: Entering directory '/home/ash/prj/lo/online/browser'
Running mocha tests...
Mocha tests finished successfully. Results in /home/ash/prj/lo/online/browser/mocha.log
make[3]: Leaving directory '/home/ash/prj/lo/online/browser'
make[2]: Leaving directory '/home/ash/prj/lo/online/browser'
make[1]: Leaving directory '/home/ash/prj/lo/online/browser'
Making check in test
make[1]: Entering directory '/home/ash/prj/lo/online/test'

Running build-time unit tests.  For more thorough testing, please run 'make check'.
Test output is in /home/ash/prj/lo/online/test/test.log and is displayed on failure.

Done test all-local
Cleaning up...

Logging at trace level to file: /tmp/coolwsd.log
make  fakesockettest
make[2]: Entering directory '/home/ash/prj/lo/online/test'
make[2]: 'fakesockettest' is up to date.
make[2]: Leaving directory '/home/ash/prj/lo/online/test'
make  check-TESTS check-local
make[2]: Entering directory '/home/ash/prj/lo/online/test'
Cleaning up...

Logging at trace level to file: /tmp/coolwsd.log
FakeSocketTest::testBasic. : OK

Done test check-local
make[3]: Entering directory '/home/ash/prj/lo/online/test'

Running unit-wopi-async-slow | unit-wopi-async-slow.log | unit-wopi-async-slow.trs ../test/run_unit.sh --test-name unit-wopi-async-slow.la --log-file unit-wopi-async-slow.log --trs-file unit-wopi-async-slow.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-async-slow.la

Running unit-tiletest | unit-tiletest.log | unit-tiletest.trs ../test/run_unit.sh --test-name unit-tiletest.la --log-file unit-tiletest.log --trs-file unit-tiletest.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-tiletest.la
Test unit-wopi-async-slow passed. Finished in 5s.

Running unit-each-view | unit-each-view.log | unit-each-view.trs ../test/run_unit.sh --test-name unit-each-view.la --log-file unit-each-view.log --trs-file unit-each-view.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-each-view.la
Test unit-each-view passed. Finished in 9s.

Running unit-httpws | unit-httpws.log | unit-httpws.trs ../test/run_unit.sh --test-name unit-httpws.la --log-file unit-httpws.log --trs-file unit-httpws.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-httpws.la
Test unit-httpws passed. Finished in 31s.

Running unit-insert-delete | unit-insert-delete.log | unit-insert-delete.trs ../test/run_unit.sh --test-name unit-insert-delete.la --log-file unit-insert-delete.log --trs-file unit-insert-delete.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-insert-delete.la
Test unit-tiletest passed. Finished in 56s.

Running unit-uno-command | unit-uno-command.log | unit-uno-command.trs ../test/run_unit.sh --test-name unit-uno-command.la --log-file unit-uno-command.log --trs-file unit-uno-command.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-uno-command.la
Test unit-uno-command passed. Finished in 8s.

Running unit-wopi-fail-upload | unit-wopi-fail-upload.log | unit-wopi-fail-upload.trs ../test/run_unit.sh --test-name unit-wopi-fail-upload.la --log-file unit-wopi-fail-upload.log --trs-file unit-wopi-fail-upload.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-fail-upload.la
Test unit-wopi-fail-upload passed. Finished in 18s.

Running unit-wopi-documentconflict | unit-wopi-documentconflict.log | unit-wopi-documentconflict.trs ../test/run_unit.sh --test-name unit-wopi-documentconflict.la --log-file unit-wopi-documentconflict.log --trs-file unit-wopi-documentconflict.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-documentconflict.la
Test unit-wopi-documentconflict passed. Finished in 16s.

Running unit-load-torture | unit-load-torture.log | unit-load-torture.trs ../test/run_unit.sh --test-name unit-load-torture.la --log-file unit-load-torture.log --trs-file unit-load-torture.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-load-torture.la
Test unit-insert-delete passed. Finished in 58s.

Running unit-wopi-save-on-exit | unit-wopi-save-on-exit.log | unit-wopi-save-on-exit.trs ../test/run_unit.sh --test-name unit-wopi-save-on-exit.la --log-file unit-wopi-save-on-exit.log --trs-file unit-wopi-save-on-exit.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-save-on-exit.la
Test unit-load-torture passed. Finished in 8s.

Running unit-crash | unit-crash.log | unit-crash.trs ../test/run_unit.sh --test-name unit-crash.la --log-file unit-crash.log --trs-file unit-crash.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-crash.la
Test unit-crash passed. Finished in 13s.

Running unit-integration | unit-integration.log | unit-integration.trs ../test/run_unit.sh --test-name unit-integration.la --log-file unit-integration.log --trs-file unit-integration.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-integration.la
Test unit-wopi-save-on-exit passed. Finished in 17s.

Running unit-calc | unit-calc.log | unit-calc.trs ../test/run_unit.sh --test-name unit-calc.la --log-file unit-calc.log --trs-file unit-calc.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-calc.la
Test unit-calc passed. Finished in 6s.

Running unit-wopi-fileurl | unit-wopi-fileurl.log | unit-wopi-fileurl.trs ../test/run_unit.sh --test-name unit-wopi-fileurl.la --log-file unit-wopi-fileurl.log --trs-file unit-wopi-fileurl.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-fileurl.la
Test unit-integration passed. Finished in 8s.

Running unit-copy-paste | unit-copy-paste.log | unit-copy-paste.trs ../test/run_unit.sh --test-name unit-copy-paste.la --log-file unit-copy-paste.log --trs-file unit-copy-paste.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-copy-paste.la
Test unit-copy-paste passed. Finished in 6s.

Running unit-http | unit-http.log | unit-http.trs ../test/run_unit.sh --test-name unit-http.la --log-file unit-http.log --trs-file unit-http.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-http.la
Test unit-wopi-fileurl passed. Finished in 9s.

Running unit-wopi-async-upload-modify | unit-wopi-async-upload-modify.log | unit-wopi-async-upload-modify.trs ../test/run_unit.sh --test-name unit-wopi-async-upload-modify.la --log-file unit-wopi-async-upload-modify.log --trs-file unit-wopi-async-upload-modify.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-async-upload-modify.la
Test unit-http passed. Finished in 6s.

Running unit-wopi-temp | unit-wopi-temp.log | unit-wopi-temp.trs ../test/run_unit.sh --test-name unit-wopi-temp.la --log-file unit-wopi-temp.log --trs-file unit-wopi-temp.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-temp.la
Test unit-wopi-async-upload-modify passed. Finished in 8s.

Running unit-cursor | unit-cursor.log | unit-cursor.trs ../test/run_unit.sh --test-name unit-cursor.la --log-file unit-cursor.log --trs-file unit-cursor.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-cursor.la
Test unit-wopi-temp passed. Finished in 6s.

Running unit-session | unit-session.log | unit-session.trs ../test/run_unit.sh --test-name unit-session.la --log-file unit-session.log --trs-file unit-session.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-session.la
Test unit-cursor passed. Finished in 5s.

Running unit-wopi-languages | unit-wopi-languages.log | unit-wopi-languages.trs ../test/run_unit.sh --test-name unit-wopi-languages.la --log-file unit-wopi-languages.log --trs-file unit-wopi-languages.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-languages.la
Test unit-session passed. Finished in 5s.

Running unit-render-shape | unit-render-shape.log | unit-render-shape.trs ../test/run_unit.sh --test-name unit-render-shape.la --log-file unit-render-shape.log --trs-file unit-render-shape.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-render-shape.la
Test unit-wopi-languages passed. Finished in 6s.

Running unit-wopi-versionrestore | unit-wopi-versionrestore.log | unit-wopi-versionrestore.trs ../test/run_unit.sh --test-name unit-wopi-versionrestore.la --log-file unit-wopi-versionrestore.log --trs-file unit-wopi-versionrestore.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-versionrestore.la
Test unit-render-shape passed. Finished in 5s.

Running unit-wopi-async-upload-close | unit-wopi-async-upload-close.log | unit-wopi-async-upload-close.trs ../test/run_unit.sh --test-name unit-wopi-async-upload-close.la --log-file unit-wopi-async-upload-close.log --trs-file unit-wopi-async-upload-close.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-async-upload-close.la
Test unit-wopi-versionrestore passed. Finished in 7s.

Running unit-wopi | unit-wopi.log | unit-wopi.trs ../test/run_unit.sh --test-name unit-wopi.la --log-file unit-wopi.log --trs-file unit-wopi.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi.la
Test unit-wopi-async-upload-close passed. Finished in 8s.

Running unit-render-search-result | unit-render-search-result.log | unit-render-search-result.trs ../test/run_unit.sh --test-name unit-render-search-result.la --log-file unit-render-search-result.log --trs-file unit-render-search-result.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-render-search-result.la
Test unit-render-search-result passed. Finished in 4s.

Running unit-tiff-load | unit-tiff-load.log | unit-tiff-load.trs ../test/run_unit.sh --test-name unit-tiff-load.la --log-file unit-tiff-load.log --trs-file unit-tiff-load.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-tiff-load.la
Test unit-wopi passed. Finished in 7s.

Running unit_wopi_renamefile | unit_wopi_renamefile.log | unit_wopi_renamefile.trs ../test/run_unit.sh --test-name unit_wopi_renamefile.la --log-file unit_wopi_renamefile.log --trs-file unit_wopi_renamefile.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit_wopi_renamefile.la
Test unit-tiff-load passed. Finished in 5s.

Running unit-wopi-async-upload-modifyclose | unit-wopi-async-upload-modifyclose.log | unit-wopi-async-upload-modifyclose.trs ../test/run_unit.sh --test-name unit-wopi-async-upload-modifyclose.la --log-file unit-wopi-async-upload-modifyclose.log --trs-file unit-wopi-async-upload-modifyclose.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-async-upload-modifyclose.la
Test unit_wopi_renamefile passed. Finished in 7s.

Running unit-storage | unit-storage.log | unit-storage.trs ../test/run_unit.sh --test-name unit-storage.la --log-file unit-storage.log --trs-file unit-storage.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-storage.la
Test unit-wopi-async-upload-modifyclose passed. Finished in 7s.

Running unit-wopi-stuck-save | unit-wopi-stuck-save.log | unit-wopi-stuck-save.trs ../test/run_unit.sh --test-name unit-wopi-stuck-save.la --log-file unit-wopi-stuck-save.log --trs-file unit-wopi-stuck-save.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-stuck-save.la
Test unit-storage passed. Finished in 8s.

Running unit-rendering-options | unit-rendering-options.log | unit-rendering-options.trs ../test/run_unit.sh --test-name unit-rendering-options.la --log-file unit-rendering-options.log --trs-file unit-rendering-options.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-rendering-options.la
Test unit-rendering-options passed. Finished in 4s.

Running unit-paste | unit-paste.log | unit-paste.trs ../test/run_unit.sh --test-name unit-paste.la --log-file unit-paste.log --trs-file unit-paste.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-paste.la
Test unit-paste passed. Finished in 5s.

Running unit-large-paste | unit-large-paste.log | unit-large-paste.trs ../test/run_unit.sh --test-name unit-large-paste.la --log-file unit-large-paste.log --trs-file unit-large-paste.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-large-paste.la
Test unit-large-paste passed. Finished in 4s.

Running unit_wopi_watermark | unit_wopi_watermark.log | unit_wopi_watermark.trs ../test/run_unit.sh --test-name unit_wopi_watermark.la --log-file unit_wopi_watermark.log --trs-file unit_wopi_watermark.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit_wopi_watermark.la
Test unit_wopi_watermark passed. Finished in 7s.

Running unit-wopi-crash-modified | unit-wopi-crash-modified.log | unit-wopi-crash-modified.trs ../test/run_unit.sh --test-name unit-wopi-crash-modified.la --log-file unit-wopi-crash-modified.log --trs-file unit-wopi-crash-modified.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-crash-modified.la
Test unit-wopi-crash-modified passed. Finished in 7s.

Running unit-typing | unit-typing.log | unit-typing.trs ../test/run_unit.sh --test-name unit-typing.la --log-file unit-typing.log --trs-file unit-typing.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-typing.la
Test unit-wopi-stuck-save passed. Finished in 33s.

Running unit-wopi-httpredirectloop | unit-wopi-httpredirectloop.log | unit-wopi-httpredirectloop.trs ../test/run_unit.sh --test-name unit-wopi-httpredirectloop.la --log-file unit-wopi-httpredirectloop.log --trs-file unit-wopi-httpredirectloop.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-httpredirectloop.la
Test unit-typing passed. Finished in 4s.

Running unit-wopi-httpredirect | unit-wopi-httpredirect.log | unit-wopi-httpredirect.trs ../test/run_unit.sh --test-name unit-wopi-httpredirect.la --log-file unit-wopi-httpredirect.log --trs-file unit-wopi-httpredirect.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-httpredirect.la
Test unit-wopi-httpredirectloop passed. Finished in 6s.

Running unit-wopi-loadencoded | unit-wopi-loadencoded.log | unit-wopi-loadencoded.trs ../test/run_unit.sh --test-name unit-wopi-loadencoded.la --log-file unit-wopi-loadencoded.log --trs-file unit-wopi-loadencoded.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-loadencoded.la
Test unit-wopi-httpredirect passed. Finished in 6s.

Running unit-load | unit-load.log | unit-load.trs ../test/run_unit.sh --test-name unit-load.la --log-file unit-load.log --trs-file unit-load.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-load.la
Test unit-wopi-loadencoded passed. Finished in 5s.

Running unit-wopi-lock | unit-wopi-lock.log | unit-wopi-lock.trs ../test/run_unit.sh --test-name unit-wopi-lock.la --log-file unit-wopi-lock.log --trs-file unit-wopi-lock.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-lock.la
Test unit-load passed. Finished in 4s.

Running unit-oauth | unit-oauth.log | unit-oauth.trs ../test/run_unit.sh --test-name unit-oauth.la --log-file unit-oauth.log --trs-file unit-oauth.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-oauth.la
Test unit-wopi-lock passed. Finished in 6s.

Running unit-wopi-httpheaders | unit-wopi-httpheaders.log | unit-wopi-httpheaders.trs ../test/run_unit.sh --test-name unit-wopi-httpheaders.la --log-file unit-wopi-httpheaders.log --trs-file unit-wopi-httpheaders.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-httpheaders.la
Test unit-oauth passed. Finished in 7s.

Running unit-wopi-ownertermination | unit-wopi-ownertermination.log | unit-wopi-ownertermination.trs ../test/run_unit.sh --test-name unit-wopi-ownertermination.la --log-file unit-wopi-ownertermination.log --trs-file unit-wopi-ownertermination.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-wopi-ownertermination.la
Test unit-wopi-ownertermination passed. Finished in 3s.

Running unit-prefork | unit-prefork.log | unit-prefork.trs ../test/run_unit.sh --test-name unit-prefork.la --log-file unit-prefork.log --trs-file unit-prefork.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-prefork.la
Test unit-wopi-httpheaders passed. Finished in 6s.

Running unit-hosting | unit-hosting.log | unit-hosting.trs ../test/run_unit.sh --test-name unit-hosting.la --log-file unit-hosting.log --trs-file unit-hosting.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-hosting.la
Test unit-hosting passed. Finished in 3s.

Running unit-bad-doc-load | unit-bad-doc-load.log | unit-bad-doc-load.trs ../test/run_unit.sh --test-name unit-bad-doc-load.la --log-file unit-bad-doc-load.log --trs-file unit-bad-doc-load.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-bad-doc-load.la
Test unit-prefork passed. Finished in 5s.

Running unit-tilecache | unit-tilecache.log | unit-tilecache.trs ../test/run_unit.sh --test-name unit-tilecache.la --log-file unit-tilecache.log --trs-file unit-tilecache.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-tilecache.la
Test unit-tilecache passed. Finished in 3s.

Running unit-timeout | unit-timeout.log | unit-timeout.trs ../test/run_unit.sh --test-name unit-timeout.la --log-file unit-timeout.log --trs-file unit-timeout.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-timeout.la
Test unit-bad-doc-load passed. Finished in 5s.

Running unit-base | unit-base.log | unit-base.trs ../test/run_unit.sh --test-name unit-base.la --log-file unit-base.log --trs-file unit-base.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unit-base.la
Test unit-timeout passed. Finished in 3s.

Running unithttplib | unithttplib.log | unithttplib.trs ../test/run_unit_standalone.sh --test-name unithttplib --log-file unithttplib.log --trs-file unithttplib.trs --color-tests no --enable-hard-errors yes --expect-failure no -- ./unithttplib
Test unit-base passed. Finished in 2s.
Test unithttplib passed. Finished in 2s.
============================================================================
Testsuite summary for coolwsd 22.05.3.1
============================================================================
# TOTAL: 52
# PASS:  52
# SKIP:  0
# XFAIL: 0
# FAIL:  0
# XPASS: 0
# ERROR: 0
============================================================================
make[3]: Leaving directory '/home/ash/prj/lo/online/test'
make[2]: Leaving directory '/home/ash/prj/lo/online/test'
make[1]: Leaving directory '/home/ash/prj/lo/online/test'
Making check in cypress_test
make[1]: Entering directory '/home/ash/prj/lo/online/cypress_test'
make  check-local
make[2]: Entering directory '/home/ash/prj/lo/online/cypress_test'
make[2]: Nothing to be done for 'check-local'.
make[2]: Leaving directory '/home/ash/prj/lo/online/cypress_test'
make[1]: Leaving directory '/home/ash/prj/lo/online/cypress_test'

real	4m11.505s
user	3m55.028s
sys	0m49.066s

real	4m11.508s
user	3m55.029s
sys	0m49.068s

>>> Limit (6) reached without failure.
