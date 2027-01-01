// <copyright file="LabelValue.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.KeyTransparency.Cryptography;
using Lucinda.KeyTransparency.Internal;
using System.Text;

namespace Lucinda.KeyTransparency.Protocol
{
    /// <summary>A value of a label, with the signature of the service operator if a third party manages the log. Section 11.5.</summary>
    internal sealed class LabelValue(byte[] value, byte[] signature)
    {
        public byte[] Value { get; } = value;

        public byte[] Signature { get; } = signature;

        public static LabelValue Read(WireReader reader, TransparencyConfiguration configuration)
        {
            return new LabelValue(reader.Opaque(4), ReadSuffix(reader, configuration));
        }

        /// <summary>Reads an <c>UpdateSuffix</c>.</summary>
        public static byte[] ReadSuffix(WireReader reader, TransparencyConfiguration configuration)
        {
            return configuration.Mode == TransparencyDeploymentMode.ThirdPartyManagement ? reader.Opaque(2) : [];
        }

        public static void WriteSuffix(WireWriter writer, TransparencyConfiguration configuration, byte[] signature)
        {
            if (configuration.Mode == TransparencyDeploymentMode.ThirdPartyManagement)
            {
                writer.Opaque(signature, 2);
            }
        }

        /// <summary>Returns the data that the service operator signs when a third party manages the log.</summary>
        public static byte[] GetSignedData(TransparencyConfiguration configuration, string label, uint version, byte[] value)
        {
            return new WireWriter().Raw(configuration.Encoded).Opaque(Encode(label), 1).UInt32(version).Opaque(value, 4).ToArray();
        }

        /// <summary>Returns the input of the verifiable random function, section 11.7.</summary>
        public static byte[] GetVrfInput(string label, uint version)
        {
            return new WireWriter().Opaque(Encode(label), 1).UInt32(version).ToArray();
        }

        /// <summary>Returns the bytes of a label. The draft leaves the encoding to the application, and this package uses UTF-8.</summary>
        public static byte[] Encode(string label)
        {
            return Encoding.UTF8.GetBytes(label);
        }

        public void Write(WireWriter writer, TransparencyConfiguration configuration)
        {
            writer.Opaque(Value, 4);
            WriteSuffix(writer, configuration, Signature);
        }

        /// <summary>Computes the commitment to the value, section 11.6.</summary>
        public byte[] Commit(TransparencyConfiguration configuration, byte[] opening, string label, uint version)
        {
            WireWriter writer = new WireWriter().Raw(opening).Opaque(Encode(label), 1).UInt32(version);
            Write(writer, configuration);
            return SuiteAlgorithms.Commit(writer.ToArray());
        }

        /// <summary>Verifies that the service operator has authorized the value.</summary>
        public void Verify(TransparencyConfiguration configuration, string label, uint version)
        {
            if (configuration.Mode == TransparencyDeploymentMode.ThirdPartyManagement &&
                !configuration.Algorithms.Signature.Verify(configuration.LeafPublicKey, GetSignedData(configuration, label, version, Value), Signature))
            {
                throw TransparencyException.Invalid("The service operator has not authorized a value.");
            }
        }
    }
}
