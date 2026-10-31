using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace Sikkerheit.PasswordAudit.Launcher
{
    // The pre-host parser accepts only the closed manifest's JSON types. Bounded
    // input, nesting, nodes and strings prevent ambiguous or unbounded inventories.
    internal sealed class StrictJson
    {
        private readonly string text;
        private int position;
        private int nodes;

        private StrictJson(byte[] raw)
        {
            Guard.Check(raw.Length > 0 && raw.Length <= 262144);
            text = new UTF8Encoding(false, true).GetString(raw);
        }

        internal static object Parse(byte[] raw)
        {
            StrictJson parser = new StrictJson(raw);
            object value = parser.Value(0);
            parser.White();
            Guard.Check(parser.position == parser.text.Length);
            return value;
        }

        private void White()
        {
            while (position < text.Length && " \t\r\n".IndexOf(text[position]) >= 0) position++;
        }

        private bool Take(char value)
        {
            White();
            if (position >= text.Length || text[position] != value) return false;
            position++;
            return true;
        }

        private object Value(int depth)
        {
            Guard.Check(depth <= 12 && ++nodes <= 2048);
            White();
            Guard.Check(position < text.Length);
            char token = text[position];
            if (token == '"') return String();
            if (Take('{'))
            {
                Dictionary<string, object> values = new Dictionary<string, object>(StringComparer.Ordinal);
                if (Take('}')) return values;
                do
                {
                    string key = String();
                    Guard.Check(!values.ContainsKey(key) && Take(':'));
                    values.Add(key, Value(depth + 1));
                    if (Take('}')) return values;
                } while (Take(','));
                throw new InvalidOperationException();
            }
            if (Take('['))
            {
                List<object> values = new List<object>();
                if (Take(']')) return values;
                do
                {
                    values.Add(Value(depth + 1));
                    if (Take(']')) return values;
                } while (Take(','));
                throw new InvalidOperationException();
            }
            foreach (string literal in new string[] { "true", "false", "null" })
            {
                if (position + literal.Length <= text.Length &&
                    System.String.CompareOrdinal(text, position, literal, 0, literal.Length) == 0)
                {
                    position += literal.Length;
                    if (literal == "null") return null;
                    return literal == "true";
                }
            }
            int first = position;
            if (position < text.Length && text[position] == '-') position++;
            int digits = position;
            while (position < text.Length && text[position] >= '0' && text[position] <= '9') position++;
            Guard.Check(position > digits && (position - digits == 1 || text[digits] != '0'));
            long number;
            Guard.Check(Int64.TryParse(text.Substring(first, position - first), NumberStyles.AllowLeadingSign,
                CultureInfo.InvariantCulture, out number));
            return number;
        }

        private string String()
        {
            Guard.Check(Take('"'));
            StringBuilder value = new StringBuilder();
            while (position < text.Length)
            {
                char character = text[position++];
                if (character == '"')
                {
                    string result = value.ToString();
                    for (int index = 0; index < result.Length; index++)
                    {
                        if (Char.IsHighSurrogate(result[index]))
                        {
                            Guard.Check(index + 1 < result.Length && Char.IsLowSurrogate(result[index + 1]));
                            index++;
                        }
                        else Guard.Check(!Char.IsLowSurrogate(result[index]));
                    }
                    return result;
                }
                Guard.Check(character >= 32);
                if (character == '\\')
                {
                    Guard.Check(position < text.Length);
                    char escaped = text[position++];
                    switch (escaped)
                    {
                        case '"': character = '"'; break;
                        case '\\': character = '\\'; break;
                        case '/': character = '/'; break;
                        case 'b': character = '\b'; break;
                        case 'f': character = '\f'; break;
                        case 'n': character = '\n'; break;
                        case 'r': character = '\r'; break;
                        case 't': character = '\t'; break;
                        case 'u':
                            Guard.Check(position + 4 <= text.Length);
                            ushort code;
                            Guard.Check(UInt16.TryParse(text.Substring(position, 4), NumberStyles.AllowHexSpecifier,
                                CultureInfo.InvariantCulture, out code));
                            character = (char)code;
                            position += 4;
                            break;
                        default: throw new InvalidOperationException();
                    }
                }
                value.Append(character);
                Guard.Check(value.Length <= 4096);
            }
            throw new InvalidOperationException();
        }
    }
}
