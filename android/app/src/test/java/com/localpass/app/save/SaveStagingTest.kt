package com.localpass.app.save

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class SaveStagingTest {
    @Test fun ownerCancellationAndDuplicateAdmission() {
        var time = 1L
        val staging = SaveStaging({ time })
        val id = requireNotNull(staging.quote("a", 0))
        assertEquals(SaveStaging.Status.PENDING, staging.admit("a", id, byteArrayOf(1, 2)))
        assertEquals(SaveStaging.Status.NOT_SAVED, staging.admit("a", id, byteArrayOf(3)))
        assertEquals(SaveStaging.Status.UNKNOWN, staging.cancel("b", id))
        assertEquals(SaveStaging.Status.PENDING, staging.status("a", id))
        assertEquals(SaveStaging.Status.NOT_SAVED, staging.cancel("a", id))
        time += 120_001
        assertEquals(SaveStaging.Status.UNKNOWN, staging.status("a", id))
        staging.close()
        assertNull(staging.quote("a", 0))
    }

    @Test fun quoteBudgetAndExpiry() {
        var time = 1L
        val staging = SaveStaging({ time })
        repeat(3) {
            val id = requireNotNull(staging.quote("a", 1))
            staging.cancel("a", id)
        }
        assertNull(staging.quote("a", 1))
        time += 60_000
        assertNotNull(staging.quote("a", 1))
        staging.close()
    }
}
