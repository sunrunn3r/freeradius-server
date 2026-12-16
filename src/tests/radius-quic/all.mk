#
#  Tests for RADIUS over QUIC (draft-local-radext-radius-quic): radclient
#  with '-P quic', the proto_radius_quic listener, and the rlm_radius QUIC
#  client.  The server tests run radiusd with radiusd.conf here, and the
#  proxy tests also run radiusd with front.conf, which proxies to it.
#
#  One script per test, as in src/tests/tls.  The comment at the top of each
#  script says what the test covers.  A script writes a receipt named after
#  itself when the test passes, so radclient_options.sh writes
#  radclient_options.receipt.
#
#  RADIUS/QUIC needs OpenSSL 4.0 or later.  With an older OpenSSL, radclient
#  has no '-P quic', and each script says that it was skipped, and passes.
#

#
#  Test name
#
TEST := test.radius-quic

#
#  TEST is a global which the next test directory overwrites.  Recipe bodies
#  are expanded long after that has happened, so a copy is kept here.
#
QUIC_TEST := test.radius-quic

FILES :=

$(eval $(call TEST_BOOTSTRAP))

#
#  quic_client_test sends malformed input on purpose, which radclient never
#  does.  See quic_client_test.c.
#
SUBMAKEFILES := quic_client_test.mk

QUIC_DIR    := $(DIR)
QUIC_OUTPUT := $(OUTPUT)

QUIC_TESTS := $(patsubst $(DIR)/%.sh,%,$(filter-out $(DIR)/common.sh,$(wildcard $(DIR)/*.sh)))

#
#  Two ports per test, from one block, so that the tests can run at the same
#  time.  See src/tests/tls/all.mk.  PORT is for the QUIC server, and
#  FRONT_PORT for the UDP server which proxies to it.
#
QUIC_PORT_COUNT := 40

QUIC_PORT_FIRST := $(unique-port $(PORT_FILE),$(QUIC_TEST),$(QUIC_PORT_COUNT),$(PORT_FIRST))
QUIC_PORTS := $(shell seq $(QUIC_PORT_FIRST) $$(($(QUIC_PORT_FIRST) + $(QUIC_PORT_COUNT) - 1)))

ifeq "$(shell test $$((2 * $(words $(QUIC_TESTS)))) -gt $(QUIC_PORT_COUNT) && echo overflow)" "overflow"
$(error src/tests/radius-quic has $(words $(QUIC_TESTS)) tests and only $(QUIC_PORT_COUNT) ports.  Raise QUIC_PORT_COUNT)
endif

#
#  QUIC_TEST_RULE defines the rule for one test.  ${1} is the test name.
#
define QUIC_TEST_RULE
QUIC_PORT.${1} := $$(word 1,$$(QUIC_PORTS))
QUIC_FRONT_PORT.${1} := $$(word 2,$$(QUIC_PORTS))
QUIC_PORTS := $$(wordlist 3,$$(words $$(QUIC_PORTS)),$$(QUIC_PORTS))
QUIC_CMD.${1} := \
	OUTPUT=$(call SHELL_QUOTE,$(QUIC_OUTPUT)) \
	TESTDIR=$(call SHELL_QUOTE,$(top_srcdir)/$(QUIC_DIR)) \
	CERTDIR=$(call SHELL_QUOTE,$(top_srcdir)/raddb/certs) \
	DICT_PATH=$(call SHELL_QUOTE,$(top_srcdir)/share/dictionary) \
	PORT=$$(QUIC_PORT.${1}) \
	FRONT_PORT=$$(QUIC_FRONT_PORT.${1}) \
	RADCLIENT=$(call SHELL_QUOTE,$(TEST_BIN)/radclient) \
	RADIUSD=$(call SHELL_QUOTE,$(TEST_BIN)/radiusd) \
	QUIC_CLIENT=$(call SHELL_QUOTE,$(TEST_BIN)/quic_client_test) \
	$(SHELL) \
	$(QUIC_DIR)/${1}.sh

$(QUIC_OUTPUT)/${1}.receipt: $(QUIC_DIR)/${1}.sh $(QUIC_DIR)/common.sh $(QUIC_DIR)/radiusd.conf $(QUIC_DIR)/front.conf $(TEST_BIN_DIR)/radclient $(TEST_BIN_DIR)/radiusd $(TEST_BIN_DIR)/quic_client_test | $(QUIC_OUTPUT) build.raddb
	@echo "RADIUS-QUIC-TEST ${1}"
	$${Q}if ! $$(QUIC_CMD.${1}) > $$@.log 2>&1 || ! test -f $$@; then \
		cat $$@.log; \
		echo "# $$@.log"; \
		echo $$(call SHELL_QUOTE,$$(QUIC_CMD.${1})); \
		rm -f $(BUILD_DIR)/tests/$(QUIC_TEST); \
		exit 1; \
	fi

QUIC_RECEIPTS += $(QUIC_OUTPUT)/${1}.receipt
endef

QUIC_RECEIPTS :=
$(foreach x,$(QUIC_TESTS),$(eval $(call QUIC_TEST_RULE,$x)))

#
#  radiusd loads proto_radius_quic, rlm_radius and the other modules at run
#  time, so make cannot see the dependency on those libraries.
#
$(eval $(call TEST_CONFIG_LIBS,$(QUIC_DIR)/radiusd.conf $(QUIC_DIR)/front.conf,$(QUIC_RECEIPTS)))

$(BUILD_DIR)/tests/$(TEST): $(QUIC_RECEIPTS)

$(TEST).help:
	@echo make $(QUIC_TEST)
