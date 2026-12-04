# Bound HTTP TLS handshakes

The HTTPS listener closes excess connections before creating handshake tasks when
64 handshakes or ready-queue deliveries are in flight. Capacity is released on
completion, failure, timeout and disconnect. Finished connections still use the
bounded ready queue and retain their native peer addresses.
