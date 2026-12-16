SUBMAKEFILES := \
	bio_base_tests.mk \
	bio_dedup_tests.mk \
	bio_fd_tests.mk \
	bio_mem_tests.mk \
	bio_pipe_tests.mk \
	bio_queue_tests.mk \
	bio_retry_tests.mk

#
#  The QUIC bio is in the TLS bio library, which is only built when the server has OpenSSL.
#
ifneq ($(OPENSSL_LIBS),)
SUBMAKEFILES += bio_quic_tests.mk
endif
