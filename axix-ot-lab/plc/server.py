#!/usr/bin/env python3
"""Minimal Modbus TCP server for OT lab. Listens on 0.0.0.0:502."""
from pymodbus.server import StartTcpServer
from pymodbus.datastore import (
    ModbusDeviceContext,
    ModbusServerContext,
    ModbusSequentialDataBlock,
)

# Coils, discrete inputs, holding regs, input regs (all zeros initially)
# pymodbus 3.10+: ModbusSlaveContext -> ModbusDeviceContext, slaves= -> devices=
store = ModbusDeviceContext(
    # pymodbus 3.11+ validates internal address >= 0; it subtracts 1 internally.
    # Starting at 1 keeps the simulated range valid.
    di=ModbusSequentialDataBlock(1, [0] * 100),
    co=ModbusSequentialDataBlock(1, [0] * 100),
    hr=ModbusSequentialDataBlock(1, [0] * 100),
    ir=ModbusSequentialDataBlock(1, [0] * 100),
)
context = ModbusServerContext(devices=store, single=True)

if __name__ == "__main__":
    StartTcpServer(context=context, address=("0.0.0.0", 502))
