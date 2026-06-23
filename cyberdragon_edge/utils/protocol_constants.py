"""Protocol constants for deterministic safety classification."""

# Function codes that imply control / write operations (safety-relevant)
CONTROL_FUNCTION_CODES = {
    "MODBUS": [0x05, 0x06, 0x10],
    "DNP3": [0x02, 0x05, 0x0D],
}
