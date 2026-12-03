package com.localpass.app.autofill

import org.junit.Assert.*
import org.junit.Test

class NativeFieldPolicyTest {
    @Test fun focusAndAmbiguityAreRejected() {
        assertFalse(acceptedFields(null, emptyList<Int>(), listOf(1)))
        assertTrue(acceptedFields(1, emptyList(), listOf(1)))
        assertTrue(acceptedFields(2, listOf(2), listOf(1)))
        assertFalse(acceptedFields(3, listOf(2), listOf(1)))
        assertFalse(acceptedFields(1, listOf(1), listOf(1)))
        assertFalse(acceptedFields(1, listOf(2, 3), listOf(1)))
        assertFalse(acceptedFields(1, emptyList(), listOf(1, 2)))
    }
}
