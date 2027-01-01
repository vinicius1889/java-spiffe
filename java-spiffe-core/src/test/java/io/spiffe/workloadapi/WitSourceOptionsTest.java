package io.spiffe.workloadapi;

import io.spiffe.svid.witsvid.WitSvidWithKey;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.time.Duration;
import java.util.List;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;

class WitSourceOptionsTest {

    @Test
    void keepsTheValuesOfTheBuilder() {
        WorkloadApiClient client = Mockito.mock(WorkloadApiClient.class);
        Function<List<WitSvidWithKey>, WitSvidWithKey> picker = svids -> svids.get(0);

        WitSourceOptions options = WitSourceOptions.builder()
                .spiffeSocketPath("unix:/tmp/agent.sock")
                .initTimeout(Duration.ofSeconds(10))
                .workloadApiClient(client)
                .svidPicker(picker)
                .build();

        assertEquals("unix:/tmp/agent.sock", options.getSpiffeSocketPath());
        assertEquals(Duration.ofSeconds(10), options.getInitTimeout());
        assertSame(client, options.getWorkloadApiClient());
        assertSame(picker, options.getSvidPicker());
    }

    @Test
    void allTheOptionsAreOptional() {
        WitSourceOptions options = WitSourceOptions.builder().build();

        assertNull(options.getSpiffeSocketPath());
        assertNull(options.getInitTimeout());
        assertNull(options.getWorkloadApiClient());
        assertNull(options.getSvidPicker());
    }
}
