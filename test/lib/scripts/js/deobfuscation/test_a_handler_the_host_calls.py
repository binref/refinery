"""
SECURITY: Node runs every program here. Each is written by hand; never add one taken from a sample.
"""
from __future__ import annotations

from test import TestBase
from test.lib.scripts import a_program
from test.lib.scripts.js.differential import (
    Program,
    Reading,
    each_program_still_prints_what_it_pins,
    node_prints_what_each_program_pins,
    prints,
)
from test.lib.scripts.js.node.oracle import host_behavior, requires_node
from test.lib.scripts.js.run import deobfuscate_source, folded

from refinery.lib.scripts.js.analysis.environment import HostEnvironment

A_LOAD_HANDLER_A_WINDOW_CALLS: dict[str, Program] = {
    'a load handler stored at the top': Program(
        a_program("""
            onload = function () { console.log('loaded'); };
            """),
        prints('loaded', 'onload=undefined'),
        Reading.WINDOW,
    ),
    'a load handler stored at the top, read for a browser': Program(
        a_program("""
            onload = function () { console.log('loaded'); };
            """),
        prints('loaded', 'onload=undefined'),
        Reading.WINDOW,
        HostEnvironment.browser,
    ),
    'a load handler stored on the window, read for a browser': Program(
        a_program("""
            window.onload = function () { console.log('loaded'); };
            """),
        prints('loaded', 'onload=undefined'),
        Reading.WINDOW,
        HostEnvironment.browser,
    ),
    'a load handler stored by a function the script calls': Program(
        a_program("""
            function install() { onload = function () { console.log('loaded'); }; }
            install();
            """),
        prints('loaded', 'onload=undefined'),
        Reading.WINDOW,
    ),
    'a load handler stored by a function called where it is written': Program(
        a_program("""
            (function () { onload = function () { console.log('loaded'); }; })();
            """),
        prints('loaded', 'onload=undefined'),
        Reading.WINDOW,
    ),
    'a load handler stored into a var by a function the script calls': Program(
        a_program("""
            var onload;
            function install() { onload = function () { console.log('loaded'); }; }
            install();
            """),
        prints('loaded', 'onload=undefined'),
        Reading.WINDOW,
    ),
}


@requires_node
class TestALoadHandlerTheWindowCallsIsKept(TestBase):

    def test_a_window_prints_what_each_row_pins(self):
        node_prints_what_each_program_pins(self, A_LOAD_HANDLER_A_WINDOW_CALLS)

    def test_each_program_still_prints_it_after_the_deobfuscation(self):
        each_program_still_prints_what_it_pins(self, A_LOAD_HANDLER_A_WINDOW_CALLS)


A_LOAD_HANDLER_LOCAL_TO_A_FUNCTION_BODY: dict[str, Program] = {
    'a function called once declaring a load handler': Program(
        a_program("""
            function install() {
              var onload = function () { console.log('loaded'); };
              onload();
            }
            install();
            """),
        prints('loaded', 'onload=undefined'),
        Reading.WINDOW,
    ),
    'a Function body declaring a load handler': Program(
        a_program("""
            new Function("var onload = function () { console.log('loaded'); }; onload();")();
            """),
        prints('loaded', 'onload=undefined'),
        Reading.WINDOW,
    ),
    'a Function body declaring a load handler, read for a browser': Program(
        a_program("""
            new Function("var onload = function () { console.log('loaded'); }; onload();")();
            """),
        prints('loaded', 'onload=undefined'),
        Reading.WINDOW,
        HostEnvironment.browser,
    ),
}


@requires_node
class TestALoadHandlerLocalToAFunctionBodyIsNotSplicedOntoTheWindow(TestBase):

    def test_a_window_prints_what_each_row_pins(self):
        node_prints_what_each_program_pins(self, A_LOAD_HANDLER_LOCAL_TO_A_FUNCTION_BODY)

    def test_each_program_still_prints_it_after_the_deobfuscation(self):
        each_program_still_prints_what_it_pins(self, A_LOAD_HANDLER_LOCAL_TO_A_FUNCTION_BODY)


@requires_node
class TestAFunctionTheAnalystDeclaredIsKeptWhereStoredOnTheGlobalObject(TestBase):

    def test_the_host_still_calls_it_after_the_deobfuscation(self):
        source = a_program("""
            globalThis.run = function () { console.log('ran'); };
            """)
        rewritten = deobfuscate_source(source, entrypoints=('run',))
        self.assertEqual(
            (host_behavior(source, calls=('run',)), host_behavior(rewritten, calls=('run',))),
            (prints('ran', 'run=undefined'), prints('ran', 'run=undefined')),
        )


class TestAHandlerIsCalledOnlyByAHostThatHasIt(TestBase):

    def test_a_message_handler_is_kept_for_a_worker(self):
        source = a_program("""
            onmessage = function (event) { postMessage(event.data); };
            """)
        self.assertIn('postMessage', folded(source, environment=HostEnvironment.worker))

    def test_an_unread_load_handler_is_removed_for_node(self):
        source = a_program("""
            onload = function () { console.log('loaded'); };
            """)
        self.assertNotIn('loaded', folded(source, environment=HostEnvironment.node))

    def test_a_fetch_handler_of_a_service_worker_is_kept_without_a_pin(self):
        source = a_program("""
            onfetch = function (event) { console.log(event.request.url); };
            """)
        self.assertIn('event.request.url', folded(source))

    def test_a_connect_handler_of_a_shared_worker_is_kept_without_a_pin(self):
        source = a_program("""
            onconnect = function (event) { console.log(event.ports.length); };
            """)
        self.assertIn('event.ports.length', folded(source))

    def test_a_touch_handler_stored_on_the_window_is_kept_for_a_browser(self):
        source = a_program("""
            window.ontouchstart = function (event) { console.log(event.touches.length); };
            """)
        self.assertIn('event.touches.length', folded(source, environment=HostEnvironment.browser))

    def test_an_abort_payment_handler_of_a_service_worker_is_kept_without_a_pin(self):
        source = a_program("""
            onabortpayment = function (event) { console.log(event.type); };
            """)
        self.assertIn('event.type', folded(source))

    def test_a_fetch_handler_is_removed_for_node(self):
        source = a_program("""
            onfetch = function (event) { console.log(event.request.url); };
            """)
        self.assertNotIn('event.request.url', folded(source, environment=HostEnvironment.node))
