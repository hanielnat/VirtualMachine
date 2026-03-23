using System.Text.RegularExpressions;

namespace VirtualMachine;

public class SimpleAssembler
{
    public static readonly Dictionary<string, byte> OpCodes = new() {
        { "NOOP",    0x00 },
        { "ADD",     0x02 },
        { "ADDI",    0x03 },
        { "SUB",     0x04 },
        { "CMP",     0x05 },
        { "MUL",     0x08 },
        { "DIV",     0x16 },
        { "LOAD",    0x32 },
        { "PUSH",    0x64 },
        { "POP",     0x65 },
        { "JMP",     0x70 },
        { "CALL",    0x71 },
        { "RET",     0x72 },
        { "JE",      0x73 },
        { "DBGDUMP", 0xC8 },
        { "PRINT",   0xCC },
        { "RES0",    0xD0 },
        { "RES1",    0xD1 },
        { "RES2",    0xD2 },
        { "RES3",    0xD3 },
    };

    public static readonly Dictionary<string, byte> LoadTargets = new() {
        { "reg", 0x00 },
        { "mem", 0x01 },
    };

    public static string[] Strip(string source) =>
        source.Split(['\n', '\r'], StringSplitOptions.RemoveEmptyEntries);

    public static byte[] Assemble(string[] source)
    {
        List<byte> program = [];
        Dictionary<string, uint> labels = [];
        List<(uint position, string label)> labelReferences = [];

        uint address = 0;
        foreach (var rawLine in source)
        {
            string line = Regex.Replace(rawLine.Split(';')[0], @"\s+", " ").Trim(); // normalize whitespace, remove comments
            if (string.IsNullOrEmpty(line))
                continue;

            if (line.EndsWith(":"))
            {
                string label = line.Substring(0, line.Length - 1).Trim();
                labels[label] = address;
                continue;
            }

            string[] parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            string mnemonic = parts[0].ToUpperInvariant();

            if (!OpCodes.TryGetValue(mnemonic, out byte opcode))
                throw new InvalidOperationException($"Unknown mnemonic: {mnemonic}");

            program.Add(opcode);
            address++;

            switch (mnemonic)
            {
                case "NOOP":
                case "ADD":
                    {
                        program.Add(byte.Parse(parts[1].Substring(1)));
                        program.Add(byte.Parse(parts[2].Substring(1)));
                        address += 2;
                        break;
                    }
                case "LOAD":
                    {
                        ParseLoad(parts, program, address, labelReferences);
                        address += CalculateLoadSize(parts);
                        break;
                    }
                default:
                    break;
            }
        }

        // Second pass: resolve labels
        foreach ((uint pos, string label) in labelReferences)
        {
            if (!labels.TryGetValue(label, out uint target))
                throw new InvalidOperationException($"Undefined label: {label}");

            byte[] targetBytes = BitConverter.GetBytes(target);
            for (int i = 0; i < 4; i++)
                program[(int)(pos + i)] = targetBytes[i];
        }

        return program.ToArray();
    }

    private static void ParseLoad(IReadOnlyList<string> parts, List<byte> program, uint address, List<(uint, string)> labelReferences)
    {
        // Expected: LOAD    [reg|mem]  target,      [imm|reg]  source [value or Rn]
        //           opcode  targetKey  targetIndex  sourceKey  sourceIndex
        // Example: LOAD reg R0, imm 42
        //          LOAD mem [100], reg R1

        const int targetIndex = 2;
        const int sourceIndex = 4;

        int idx = 1;
        string targetKey = parts[idx++].ToLower();

        if (!LoadTargets.TryGetValue(targetKey, out byte targetType))
            throw new ArgumentException($"Invalid target: {targetKey}");

        program.Add(targetType);

        if (!parts[targetIndex].EndsWith(","))
            throw new FormatException("Expected comma");

        idx += 1;

        string sourceKey = parts[idx++].ToLower(); // "imm" or "reg" (after comma)

        byte sourceType = sourceKey switch
        {
            "imm" => 0x00,
            "reg" => 0x01,
            _ => throw new ArgumentException($"Invalid source kind: {sourceKey}")
        };

        program.Add(sourceType);

        if (sourceType == 0x00) // immediate
            program.AddRange(BitConverter.GetBytes(int.Parse(parts[sourceIndex])));
        else                    // from register
            program.Add(byte.Parse(parts[sourceIndex].Substring(1)));

        // Target-specific operand
        if (targetType == 0x00) // register
        {
            // TODO: parse string(RX) in 0x0X
            program.Add(byte.Parse(parts[targetIndex].Split(",")[0]));
        }
        else                    // memory
        {
            string addressStr = parts[targetIndex];
            if (addressStr.StartsWith("["))
                addressStr = addressStr.Trim('[', ']');

            if (int.TryParse(addressStr, out int immAddress))
            {
                program.AddRange(BitConverter.GetBytes(immAddress));
            }
            else
            {
                // Label reference for address
                program.AddRange(new byte[4]);
                labelReferences.Add((address + (uint)program.Count - 4, addressStr));
            }
        }
    }

    // Base: opcode + target + source = 3, plus value (4) or reg (1), plus target operand (1 or 4)
    private static uint CalculateLoadSize(IReadOnlyList<string> parts)
        => 3 + (parts[4].ToLower() == "imm" ? 4u : 1u) + (parts[1].ToLower() == "reg" ? 1u : 4u);
}

public class SimpleVM
{
    public uint IP;

    // OPCODES
    public const byte NOOP = 0x00;
    public const byte ADD = 0x02;  // ADD reg1, reg2
    public const byte ADDI = 0x03; // ADD reg, x, y
    public const byte SUB = 0x04;
    public const byte CMP = 0x05;  // CMP reg1, reg2 (sets FLAG_ZERO if equal)
    public const byte MUL = 0x08;
    public const byte DIV = 0x16;
    public const byte LOAD = 0x32;
    // LOAD targets
    public const byte LOAD_REGISTER = 0x00;
    public const byte LOAD_MEMORY = 0x01;

    public const byte PUSH = 0x64;
    public const byte POP = 0x65;
    public const byte JMP = 0x70;  // JMP to address (4 bytes)
    public const byte CALL = 0x71; // CALL to absolute address (4 bytes)
    public const byte RET = 0x72;  // RET from subroutine (no operands)
    public const byte JE = 0x73;   // JMP to address if FLAG_ZERO is set


    public const byte DBGDUMP = 0xC8;
    public const byte PRINT = 0xCC;

    private int _flags;
    public const int FLAG_ZERO = 0x01; // Bit 0: Set if last comparison/operation resulted in zero

    private const int _numRegisters = 4;
    private int[] _registers;

    private const int _maxMemorySize = 1024;
    private int[] _memory;

    private const int _maxStackSize = 1024;
    private Stack<int> _stack;

    public SimpleVM()
    {
        _registers = new int[_numRegisters];
        _memory = new int[_maxMemorySize];
        _stack = new Stack<int>(_maxStackSize);
    }

    private int GetRegister(uint index)
    {
        if (index >= _numRegisters)
            throw new ArgumentOutOfRangeException("Index greater than available register index");

        return _registers[index];
    }

    private void SetRegister(uint index, int data)
    {
        if (index >= _numRegisters)
            throw new ArgumentOutOfRangeException("Index greater than available register index");

        _registers[index] = data;
    }

    private int GetMemory(uint address)
    {
        if (address >= _maxMemorySize)
            throw new ArgumentOutOfRangeException("Index greater than memory size");

        return _memory[address];
    }

    private void SetMemory(uint address, int data)
    {
        if (address >= _maxMemorySize)
            throw new ArgumentOutOfRangeException("Address greater than memory size");

        _memory[address] = data;
    }

    private void PushToStack(int data)
    {
        if (_stack.Count > _maxStackSize)
            throw new StackOverflowException();

        _stack.Push(data);
    }

    private int PopFromStack()
    {
        if (_stack.Count == 0)
            throw new InvalidOperationException("Stack underflow");

        return _stack.Pop();
    }

    private void LoadValue(byte targetType, byte[] program)
    {
        byte sourceType = program[IP++];
        int value;

        if (sourceType == 0) // Immediate (4 bytes)
        {
            value = BitConverter.ToInt32(program, (int)IP);
            IP += 4;
        }
        else if (sourceType == 1) // From register
        {
            byte srcReg = program[IP++];
            value = GetRegister(srcReg);
        }
        else
        {
            throw new InvalidOperationException("Unknown source type");
        }

        switch (targetType)
        {
            case LOAD_REGISTER:
                byte regIndex = program[IP++];
                SetRegister(regIndex, value);
                break;

            case LOAD_MEMORY:
                int addr = BitConverter.ToInt32(program, (int)IP);
                IP += 4;
                SetMemory((uint)addr, value);
                break;

            default:
                throw new InvalidOperationException("Unknown target type");
        }
    }

    public void Run(string file)
    {
        Read(File.ReadAllBytes(file));
    }

    public void Run(byte[] program)
    {
        Read(program);
    }

    private void Read(byte[] program)
    {
        var programSize = program.Length;
        while (IP < programSize)
        {
            byte opcode = program[IP];
            IP += 1;

            switch (opcode)
            {
                case NOOP:
                    {
                        continue;
                    }

                case ADD:
                    {
                        var regIndex1 = program[IP++];
                        var regIndex2 = program[IP++];

                        SetRegister(regIndex1, GetRegister(regIndex1) +
                            GetRegister(regIndex2));

                        break;
                    }

                case ADDI:
                    {
                        var regIndex = program[IP++];

                        var lhs = BitConverter.ToInt32(program, (int)IP);

                        IP += 4;

                        var rhs = BitConverter.ToInt32(program, (int)IP);

                        IP += 4;

                        SetRegister(regIndex, lhs + rhs);

                        break;
                    }

                case CMP:
                    {
                        var regIndex1 = program[IP++];
                        var regIndex2 = program[IP++];

                        var regValue1 = GetRegister(regIndex1);
                        var regValue2 = GetRegister(regIndex2);

                        if (regValue1 == regValue2)
                            _flags |= FLAG_ZERO;
                        else
                            _flags &= ~FLAG_ZERO;

                        break;
                    }

                case LOAD:
                    {
                        byte targetType = program[IP++];
                        LoadValue(targetType, program);
                        break;
                    }

                case PUSH:
                    {
                        byte data = program[IP++];
                        PushToStack(data);
                        break;
                    }

                case POP:
                    {
                        PopFromStack();
                        break;
                    }

                case JMP:
                    {
                        uint target = BitConverter.ToUInt32(program, (int)IP);
                        IP += 4;

                        if (target > program.Length || target < 0)
                            throw new InvalidOperationException("JMP target out of bounds");

                        IP = target;
                        break;
                    }

                case JE:
                    {
                        uint target = BitConverter.ToUInt32(program, (int)IP);

                        IP += 4;

                        if ((_flags & FLAG_ZERO) != 0)
                            IP = target;

                        break;

                    }

                case CALL:
                    {
                        uint target = BitConverter.ToUInt32(program, (int)IP);
                        IP += 4;

                        if (target > program.Length || target < 0)
                            throw new InvalidOperationException("CALL target out of bounds");

                        PushToStack((int)IP);
                        IP = target;
                        break;
                    }

                case RET:
                    {
                        int returnAddress = PopFromStack();
                        if (returnAddress < 0)
                            throw new InvalidOperationException("RET return address must be greater >= 0");

                        IP = (uint)returnAddress;
                        break;
                    }

                case PRINT:
                    {
                        byte regIndex = program[IP];
                        Console.WriteLine(GetRegister(regIndex));
                        IP += 1;
                        break;
                    }

                case DBGDUMP:
                    {
                        Console.WriteLine($"Max registers: {_numRegisters}");
                        for (int i = 0; i < _numRegisters; ++i)
                        {
                            Console.Write($"R{i}: {_registers[i]} ");
                        }

                        Console.WriteLine();
                        Console.WriteLine($"Stack size: {_stack.Count}");
                        var nonZero = _memory.GroupBy(n => n != 0).Count();
                        Console.WriteLine($"Memory used: {nonZero}");

                        Console.WriteLine("----");

                        Console.WriteLine($"IP: {IP}, Program size: {programSize}");
                        break;
                    }
            }
            ;
        }

        IP = 0;

        for (int i = 0; i < _numRegisters; ++i)
        {
            _registers[i] = 0;
        }

        _memory = new int[_maxMemorySize];
        _stack = new Stack<int>(_maxStackSize);
    }
};

public class Program
{
    static void Main()
    {
        var vm = new SimpleVM();
        byte[] testProgramMemory =
        [
            //  LOAD  reg,  imm,  2,                      R0
            0x32, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,

            //  LOAD  mem,  reg,  R0,   [16]
                0x32, 0x01, 0x01, 0x00, 0x10, 0x00, 0x00, 0x00,

                0x64, 0x42,                    // PUSH 0x42
                0x65,                          // POP

            //  ADD   R2,   1                       1
                0x03, 0x02, 0x01, 0x00, 0x00 , 0x00, 0x01, 0x00, 0x00 , 0x00,

            //  ADD   R0,   R2
                0x02, 0x00, 0x02,

                0xC8    // DBGDUMP
        ];

        byte[] testProgramFlow = [
            // Initialize
            0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  // LOAD R0 = 0 (counter)
                0x32, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x00, 0x01,  // LOAD R1 = 10 (limit)
                0x32, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02,  // LOAD R2 = 1 (increment)

                // CALL subroutine at address 0x1E (30 decimal: after 3*8 +5 =24+5=29, next 30)
                // 3 LOADs = 24 bytes (0 to 23), CALL at 24-28, sub at 29 = 0x1D
                0x71, 0x1D, 0x00, 0x00, 0x00,

                0xC8,  // DBGDUMP after loop
                0x70, 0x36, 0x00, 0x00, 0x00,  // JMP 0x33 (jump to end of program after loop)

                // Subroutine at 0x1D (29)
                0xCC, 0x00,  // PRINT R0
                0x02, 0x00, 0x02,  // ADD R0, R2  (increment R0 by 1)
                0x05, 0x00, 0x01,  // CMP R0, R1
                0x73, 0x2F, 0x00, 0x00, 0x00,  // JE to exit (address after RET, 0x2F =47, adjust)
                0x71, 0x1D, 0x00, 0x00, 0x00,  // CALL self (recursive)
                0x72   // RET
        ];

        // vm.Run(testProgramFlow);
        // vm.Run(testProgramMemory);

        string testProgramAssembly = @"
            main:
                LOAD reg R1, imm 1
                ADD R0, R1
        ";

        byte[] testProgramAssembled = SimpleAssembler.Assemble(SimpleAssembler.Strip(testProgramAssembly));
        vm.Run(testProgramAssembled);
    }
}