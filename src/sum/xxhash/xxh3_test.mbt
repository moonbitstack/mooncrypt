// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn seq_bytes(n : Int32) -> Bytes {
  let out = FixedArray::make(n, b'\x00')
  for i in 0..<n {
    out[i] = ((i * 0x9E + 0x37) & 0xFF).to_byte()
  }
  Bytes::from_array(out)
}

///|
fn custom_secret(n : Int32) -> Bytes {
  let out = FixedArray::make(n, b'\x00')
  for i in 0..<n {
    out[i] = ((i * 0x5D + 0xA3) & 0xFF).to_byte()
  }
  Bytes::from_array(out)
}

///|
priv struct SeedCase {
  n : Int32
  seed : UInt64
  h64 : UInt64
  hi : UInt64
  lo : UInt64
}

///|
priv struct SecCase {
  sl : Int32
  n : Int32
  h64 : UInt64
  hi : UInt64
  lo : UInt64
}

///|
/// Reference vectors emitted by official Cyan4973/xxHash v0.8.3 (`xxhash.h`).
let seed_cases : Array[SeedCase] = [
  {
    n: 0,
    seed: 0x0000000000000000UL,
    h64: 0x2d06800538d394c2UL,
    hi: 0x99aa06d3014798d8UL,
    lo: 0x6001c324468d497fUL,
  },
  {
    n: 1,
    seed: 0x0000000000000000UL,
    h64: 0x06eed105b82285faUL,
    hi: 0xdbd6a1e71414294cUL,
    lo: 0x06eed105b82285faUL,
  },
  {
    n: 2,
    seed: 0x0000000000000000UL,
    h64: 0x8347f32891816270UL,
    hi: 0xce1c38d95f853b7bUL,
    lo: 0x8347f32891816270UL,
  },
  {
    n: 3,
    seed: 0x0000000000000000UL,
    h64: 0xa77baaef82d87816UL,
    hi: 0x9a3fa3e13b876373UL,
    lo: 0xa77baaef82d87816UL,
  },
  {
    n: 4,
    seed: 0x0000000000000000UL,
    h64: 0x275b19e055945168UL,
    hi: 0xaf5872774dee5141UL,
    lo: 0x8bd72a5ae34b4928UL,
  },
  {
    n: 7,
    seed: 0x0000000000000000UL,
    h64: 0x8f621b6486b13494UL,
    hi: 0x263116ba89b2729dUL,
    lo: 0x95a8a4300ca86d94UL,
  },
  {
    n: 8,
    seed: 0x0000000000000000UL,
    h64: 0x83d482f6a02d47eeUL,
    hi: 0xa8909de6be932a66UL,
    lo: 0x9b27c3257f019ffeUL,
  },
  {
    n: 9,
    seed: 0x0000000000000000UL,
    h64: 0x839725ef742f43bbUL,
    hi: 0xd0a1aac6d9ba36b9UL,
    lo: 0x81e4573d5d4068a2UL,
  },
  {
    n: 12,
    seed: 0x0000000000000000UL,
    h64: 0x38f50cde3aa03168UL,
    hi: 0x161ba44247b0c484UL,
    lo: 0xd7cf128319908d45UL,
  },
  {
    n: 16,
    seed: 0x0000000000000000UL,
    h64: 0x9cb803c6eadcbcd7UL,
    hi: 0x05f96b8e8f9c59c6UL,
    lo: 0x473441c904cab0d6UL,
  },
  {
    n: 17,
    seed: 0x0000000000000000UL,
    h64: 0x2aa1a9444aaafdbaUL,
    hi: 0xcda43521280d0aa3UL,
    lo: 0x3220a720127e5804UL,
  },
  {
    n: 32,
    seed: 0x0000000000000000UL,
    h64: 0xe7ef46d68269e8c7UL,
    hi: 0xa0371ac3adf35de9UL,
    lo: 0x709f251478a3ccffUL,
  },
  {
    n: 64,
    seed: 0x0000000000000000UL,
    h64: 0xda16acdaa433f853UL,
    hi: 0xe6b83eac6fff770cUL,
    lo: 0xf38737b921d4fa1fUL,
  },
  {
    n: 96,
    seed: 0x0000000000000000UL,
    h64: 0x2347700116f50681UL,
    hi: 0x1966b069cbb1688cUL,
    lo: 0x35d06d0f1bd9b07cUL,
  },
  {
    n: 128,
    seed: 0x0000000000000000UL,
    h64: 0x51dab6ef23caa923UL,
    hi: 0x20a6db69231e5d0bUL,
    lo: 0x8980174f17874ddeUL,
  },
  {
    n: 129,
    seed: 0x0000000000000000UL,
    h64: 0x98715b3f44c0d93eUL,
    hi: 0x54c4fb30176453fcUL,
    lo: 0x8e4a7572008e8460UL,
  },
  {
    n: 160,
    seed: 0x0000000000000000UL,
    h64: 0x46991668ac87c768UL,
    hi: 0xa36620987d7617b2UL,
    lo: 0x8827787d56c7eb6fUL,
  },
  {
    n: 192,
    seed: 0x0000000000000000UL,
    h64: 0xa0031a51feba4c32UL,
    hi: 0x15673290dc9e00b6UL,
    lo: 0x1511ff2c44c7bd97UL,
  },
  {
    n: 240,
    seed: 0x0000000000000000UL,
    h64: 0x29f0b1865de7c3f9UL,
    hi: 0xdef5b69189e9adbeUL,
    lo: 0xa02b102a9f0c2829UL,
  },
  {
    n: 241,
    seed: 0x0000000000000000UL,
    h64: 0xe02c7b0b93c68139UL,
    hi: 0x09ab65154250cdacUL,
    lo: 0xe02c7b0b93c68139UL,
  },
  {
    n: 256,
    seed: 0x0000000000000000UL,
    h64: 0x3317eb3dadf58655UL,
    hi: 0x9c2b0ac9f8b4536fUL,
    lo: 0x3317eb3dadf58655UL,
  },
  {
    n: 512,
    seed: 0x0000000000000000UL,
    h64: 0x02f657626b123248UL,
    hi: 0x0a6b97627d661815UL,
    lo: 0x02f657626b123248UL,
  },
  {
    n: 1024,
    seed: 0x0000000000000000UL,
    h64: 0x076ad253f271e3a8UL,
    hi: 0x95b252163396e6f8UL,
    lo: 0x076ad253f271e3a8UL,
  },
  {
    n: 1025,
    seed: 0x0000000000000000UL,
    h64: 0x888c5c0053b21de5UL,
    hi: 0x8cf86519d6cfb67eUL,
    lo: 0x888c5c0053b21de5UL,
  },
  {
    n: 2048,
    seed: 0x0000000000000000UL,
    h64: 0x844c245b5bbe2927UL,
    hi: 0x25610889d8830be0UL,
    lo: 0x844c245b5bbe2927UL,
  },
  {
    n: 4096,
    seed: 0x0000000000000000UL,
    h64: 0xd632083830cc8302UL,
    hi: 0x62a391f9a69bea51UL,
    lo: 0xd632083830cc8302UL,
  },
  {
    n: 0,
    seed: 0x9e3779b185ebca87UL,
    h64: 0x07f70f819703314dUL,
    hi: 0x45ef6ddc7afb225aUL,
    lo: 0xf9ece1036ecbb2edUL,
  },
  {
    n: 1,
    seed: 0x9e3779b185ebca87UL,
    h64: 0x711f3c787ea6176dUL,
    hi: 0x53696dbbcb365dffUL,
    lo: 0x711f3c787ea6176dUL,
  },
  {
    n: 2,
    seed: 0x9e3779b185ebca87UL,
    h64: 0xb33fcf3a07826e8cUL,
    hi: 0x270e0903358fb9bfUL,
    lo: 0xb33fcf3a07826e8cUL,
  },
  {
    n: 3,
    seed: 0x9e3779b185ebca87UL,
    h64: 0x1ce11f4b8488fcb5UL,
    hi: 0x94a697b51f851b50UL,
    lo: 0x1ce11f4b8488fcb5UL,
  },
  {
    n: 4,
    seed: 0x9e3779b185ebca87UL,
    h64: 0xaa4dae8a9f3061a8UL,
    hi: 0xfebb5e0dc66d83ffUL,
    lo: 0x749c903176ad39feUL,
  },
  {
    n: 7,
    seed: 0x9e3779b185ebca87UL,
    h64: 0xc99a981e79c7418dUL,
    hi: 0x3111c97f73aa53c6UL,
    lo: 0xedf791342438a8c6UL,
  },
  {
    n: 8,
    seed: 0x9e3779b185ebca87UL,
    h64: 0x2dc22be86e300d16UL,
    hi: 0x04664522f1d53872UL,
    lo: 0x833facabb62946e0UL,
  },
  {
    n: 9,
    seed: 0x9e3779b185ebca87UL,
    h64: 0x47d6550444010e78UL,
    hi: 0x30f046a6c3558524UL,
    lo: 0x031ab61163f000a2UL,
  },
  {
    n: 12,
    seed: 0x9e3779b185ebca87UL,
    h64: 0xe430aefa2bff9fe8UL,
    hi: 0xb99af37216723fd0UL,
    lo: 0x3e980274152d26f5UL,
  },
  {
    n: 16,
    seed: 0x9e3779b185ebca87UL,
    h64: 0xdaef53e5dad97b76UL,
    hi: 0x5ed1305fdab554b3UL,
    lo: 0x1cb8b11bf3a5c503UL,
  },
  {
    n: 17,
    seed: 0x9e3779b185ebca87UL,
    h64: 0x41c442f6ece02922UL,
    hi: 0x50308cf4aa490eaaUL,
    lo: 0x1f4b84069fe62875UL,
  },
  {
    n: 32,
    seed: 0x9e3779b185ebca87UL,
    h64: 0x669e9dca7c2af99dUL,
    hi: 0xe0465ed0271e6022UL,
    lo: 0x11dade1a2e0c828aUL,
  },
  {
    n: 64,
    seed: 0x9e3779b185ebca87UL,
    h64: 0x517040b6db823f61UL,
    hi: 0x987ef7b52a9f3033UL,
    lo: 0xb0981db2e002cf44UL,
  },
  {
    n: 96,
    seed: 0x9e3779b185ebca87UL,
    h64: 0xd3385c8521bf480cUL,
    hi: 0x2813b651d7d5d631UL,
    lo: 0x20450ab31a502540UL,
  },
  {
    n: 128,
    seed: 0x9e3779b185ebca87UL,
    h64: 0xa7e10f5dedf49414UL,
    hi: 0xd79089d2abc9d9ccUL,
    lo: 0x46333871350a195cUL,
  },
  {
    n: 129,
    seed: 0x9e3779b185ebca87UL,
    h64: 0x4b13423873020e2bUL,
    hi: 0x55efc88fdfdf1b81UL,
    lo: 0x263aea96650a2ac9UL,
  },
  {
    n: 160,
    seed: 0x9e3779b185ebca87UL,
    h64: 0xea08f0af7cda4425UL,
    hi: 0x1edf8b8e6fb7dff4UL,
    lo: 0xc2817ef1b800856bUL,
  },
  {
    n: 192,
    seed: 0x9e3779b185ebca87UL,
    h64: 0xd9f74aae6fc8990cUL,
    hi: 0x9d4df2ba7dd83615UL,
    lo: 0x41bb20c85da54057UL,
  },
  {
    n: 240,
    seed: 0x9e3779b185ebca87UL,
    h64: 0xabd6add10e6c29c0UL,
    hi: 0x63b23e5c98076a4fUL,
    lo: 0xb836709351000c91UL,
  },
  {
    n: 241,
    seed: 0x9e3779b185ebca87UL,
    h64: 0xf83199710bc8f179UL,
    hi: 0xa2b257d8342d6aadUL,
    lo: 0xf83199710bc8f179UL,
  },
  {
    n: 256,
    seed: 0x9e3779b185ebca87UL,
    h64: 0x408b8c7d7f1a98e5UL,
    hi: 0x8d7de0666231aafeUL,
    lo: 0x408b8c7d7f1a98e5UL,
  },
  {
    n: 512,
    seed: 0x9e3779b185ebca87UL,
    h64: 0xfa2fa0e885e35cdeUL,
    hi: 0x5711a718c9b4b75aUL,
    lo: 0xfa2fa0e885e35cdeUL,
  },
  {
    n: 1024,
    seed: 0x9e3779b185ebca87UL,
    h64: 0x08f27f788732c3d4UL,
    hi: 0x7b3b7251076e349bUL,
    lo: 0x08f27f788732c3d4UL,
  },
  {
    n: 1025,
    seed: 0x9e3779b185ebca87UL,
    h64: 0x8b8117ef41c0c5f5UL,
    hi: 0xcd1acf2e12545a16UL,
    lo: 0x8b8117ef41c0c5f5UL,
  },
  {
    n: 2048,
    seed: 0x9e3779b185ebca87UL,
    h64: 0x18b265ccf28e7d9cUL,
    hi: 0x6a1bfce09cd1db9cUL,
    lo: 0x18b265ccf28e7d9cUL,
  },
  {
    n: 4096,
    seed: 0x9e3779b185ebca87UL,
    h64: 0xef030e65381053d9UL,
    hi: 0x05e10d716bd29d64UL,
    lo: 0xef030e65381053d9UL,
  },
  {
    n: 0,
    seed: 0x0123456789abcdefUL,
    h64: 0xcc1ca35a1b089c5cUL,
    hi: 0xa4cb05dbbf09907aUL,
    lo: 0xaaa287af24a9bb3aUL,
  },
  {
    n: 1,
    seed: 0x0123456789abcdefUL,
    h64: 0x0cccade91dd4bccaUL,
    hi: 0x27d060ef5b9f10d5UL,
    lo: 0x0cccade91dd4bccaUL,
  },
  {
    n: 2,
    seed: 0x0123456789abcdefUL,
    h64: 0x28b64eda0fa6e547UL,
    hi: 0x58cca78d3d17437eUL,
    lo: 0x28b64eda0fa6e547UL,
  },
  {
    n: 3,
    seed: 0x0123456789abcdefUL,
    h64: 0x707c33086b2c8f09UL,
    hi: 0xaacd5c33486e0297UL,
    lo: 0x707c33086b2c8f09UL,
  },
  {
    n: 4,
    seed: 0x0123456789abcdefUL,
    h64: 0xb31f56f77e23f3e9UL,
    hi: 0x82bdfe3c9640757aUL,
    lo: 0xcad531d8e5c65809UL,
  },
  {
    n: 7,
    seed: 0x0123456789abcdefUL,
    h64: 0x04d33ff9ea815f34UL,
    hi: 0xf4ad8e2a2e368692UL,
    lo: 0xf6288b79bd00804bUL,
  },
  {
    n: 8,
    seed: 0x0123456789abcdefUL,
    h64: 0xceb41812b41b576eUL,
    hi: 0xa1f73a8f14a61af4UL,
    lo: 0x14647c6a18bd3a40UL,
  },
  {
    n: 9,
    seed: 0x0123456789abcdefUL,
    h64: 0xb7f180359b8220dfUL,
    hi: 0xc8cc06982e2f0608UL,
    lo: 0x59e2c929ad3d209bUL,
  },
  {
    n: 12,
    seed: 0x0123456789abcdefUL,
    h64: 0x8e4c71a6385e2ecfUL,
    hi: 0x0c692b633e473279UL,
    lo: 0xea180054c13a6795UL,
  },
  {
    n: 16,
    seed: 0x0123456789abcdefUL,
    h64: 0x2f614fd7fae5d2f5UL,
    hi: 0x322393c1e97441d2UL,
    lo: 0xc4ba251db32d6e49UL,
  },
  {
    n: 17,
    seed: 0x0123456789abcdefUL,
    h64: 0xeef8cfb0a15de4eaUL,
    hi: 0x9654e4e59fdd4611UL,
    lo: 0xf45c83577860d89fUL,
  },
  {
    n: 32,
    seed: 0x0123456789abcdefUL,
    h64: 0x1d75b69604b8a06aUL,
    hi: 0xb19596725393ecd4UL,
    lo: 0x6fe142c36710e4edUL,
  },
  {
    n: 64,
    seed: 0x0123456789abcdefUL,
    h64: 0x60a6b0071e508701UL,
    hi: 0xf5b4f2c6b090e43bUL,
    lo: 0xf769f2c9ef51a827UL,
  },
  {
    n: 96,
    seed: 0x0123456789abcdefUL,
    h64: 0xe382d6167b679966UL,
    hi: 0x6350f6455a46e75eUL,
    lo: 0x66475f1c541b6c3eUL,
  },
  {
    n: 128,
    seed: 0x0123456789abcdefUL,
    h64: 0xf5aa584dc417f19fUL,
    hi: 0xed078e7d8f04b1e6UL,
    lo: 0x0ea779d412154982UL,
  },
  {
    n: 129,
    seed: 0x0123456789abcdefUL,
    h64: 0x9c1afc70d06f699dUL,
    hi: 0x5829f8015c7871fdUL,
    lo: 0x6d3c0d519a240e8eUL,
  },
  {
    n: 160,
    seed: 0x0123456789abcdefUL,
    h64: 0x036b3dbe13597552UL,
    hi: 0x2432b5a30ecb9bd2UL,
    lo: 0xf390c04fc2404c9aUL,
  },
  {
    n: 192,
    seed: 0x0123456789abcdefUL,
    h64: 0x35b925872626c507UL,
    hi: 0x11c97bccf8e414c5UL,
    lo: 0x5fca678108a42394UL,
  },
  {
    n: 240,
    seed: 0x0123456789abcdefUL,
    h64: 0xd1cc73cbeb2980a4UL,
    hi: 0x2093e30cc734f762UL,
    lo: 0x475d66c5e8ce6b62UL,
  },
  {
    n: 241,
    seed: 0x0123456789abcdefUL,
    h64: 0xbe6c078c6e0c820eUL,
    hi: 0x577de8d92ed7cc5dUL,
    lo: 0xbe6c078c6e0c820eUL,
  },
  {
    n: 256,
    seed: 0x0123456789abcdefUL,
    h64: 0x4620a0021a0ee65bUL,
    hi: 0xbfed8d08ab7c38beUL,
    lo: 0x4620a0021a0ee65bUL,
  },
  {
    n: 512,
    seed: 0x0123456789abcdefUL,
    h64: 0x054b86e6cf00760bUL,
    hi: 0x19ac6beb3f531d64UL,
    lo: 0x054b86e6cf00760bUL,
  },
  {
    n: 1024,
    seed: 0x0123456789abcdefUL,
    h64: 0xdadedb3d3a8d1447UL,
    hi: 0x2121645a30ae97d4UL,
    lo: 0xdadedb3d3a8d1447UL,
  },
  {
    n: 1025,
    seed: 0x0123456789abcdefUL,
    h64: 0x804212e7808f71b9UL,
    hi: 0x87a8436a75c779e7UL,
    lo: 0x804212e7808f71b9UL,
  },
  {
    n: 2048,
    seed: 0x0123456789abcdefUL,
    h64: 0x097c00ccb9aba063UL,
    hi: 0xf094b9276b7f474cUL,
    lo: 0x097c00ccb9aba063UL,
  },
  {
    n: 4096,
    seed: 0x0123456789abcdefUL,
    h64: 0x6f7ce159f8cfcfcfUL,
    hi: 0xb0238b2c344cba9eUL,
    lo: 0x6f7ce159f8cfcfcfUL,
  },
]

///|
let sec_cases : Array[SecCase] = [
  {
    sl: 136,
    n: 0,
    h64: 0x71325b22171b088aUL,
    hi: 0x00acc924482ec1caUL,
    lo: 0x8881bd0fe9ce856cUL,
  },
  {
    sl: 136,
    n: 1,
    h64: 0x400aeefe4d4d2e14UL,
    hi: 0x95ef285f53c4109aUL,
    lo: 0x400aeefe4d4d2e14UL,
  },
  {
    sl: 136,
    n: 2,
    h64: 0x86b2895c9b0a9abaUL,
    hi: 0xbd3f53e5965e55ffUL,
    lo: 0x86b2895c9b0a9abaUL,
  },
  {
    sl: 136,
    n: 3,
    h64: 0xfdb55199ca47a6c7UL,
    hi: 0x3677748ee83aa57aUL,
    lo: 0xfdb55199ca47a6c7UL,
  },
  {
    sl: 136,
    n: 4,
    h64: 0xc15f9b59f1eff832UL,
    hi: 0x6b9405ab02a02defUL,
    lo: 0xc08b72a3a9defc50UL,
  },
  {
    sl: 136,
    n: 7,
    h64: 0x3020cea9bd1cd7eeUL,
    hi: 0x54942b3dd45c2d23UL,
    lo: 0xc41a7c8674ecc3ccUL,
  },
  {
    sl: 136,
    n: 8,
    h64: 0x7ab9dcb7e520815fUL,
    hi: 0xe75156cf62dd48beUL,
    lo: 0x62fcdd7cb17c586dUL,
  },
  {
    sl: 136,
    n: 9,
    h64: 0xbf2f473bb9525d92UL,
    hi: 0x95a75ea2a098120dUL,
    lo: 0xf20b38f9ab61e5f2UL,
  },
  {
    sl: 136,
    n: 12,
    h64: 0xe37e187a4f111d43UL,
    hi: 0x40f1318e058be8f0UL,
    lo: 0x77fe8f2b9a7a098fUL,
  },
  {
    sl: 136,
    n: 16,
    h64: 0x3bfe069e2f7b0db9UL,
    hi: 0x1df79f1642ceb203UL,
    lo: 0x4e81916eedcde634UL,
  },
  {
    sl: 136,
    n: 17,
    h64: 0xcc1d1afdd34dd66fUL,
    hi: 0xb0db2d85ec6ee438UL,
    lo: 0xadfda4866ceb489eUL,
  },
  {
    sl: 136,
    n: 32,
    h64: 0xf7edda715abd37ceUL,
    hi: 0xd18fb17879d11df8UL,
    lo: 0x1bd06d989d1834d5UL,
  },
  {
    sl: 136,
    n: 64,
    h64: 0x588df04195d7c034UL,
    hi: 0x4e523aefd883b9bdUL,
    lo: 0x774fcfc4fee88130UL,
  },
  {
    sl: 136,
    n: 96,
    h64: 0xd0c77465f73290d1UL,
    hi: 0x3efb2a94f19ef1a2UL,
    lo: 0x87023b06f5eedeffUL,
  },
  {
    sl: 136,
    n: 128,
    h64: 0x6f8c90539af87349UL,
    hi: 0x6e0a96197cdd58cbUL,
    lo: 0x7d775a141ea93827UL,
  },
  {
    sl: 136,
    n: 129,
    h64: 0xf0ab53e4f06ae840UL,
    hi: 0x0fd5406babab34cbUL,
    lo: 0x655875135d519994UL,
  },
  {
    sl: 136,
    n: 160,
    h64: 0x37e4b4cd5595f0f8UL,
    hi: 0x189e59c93b09dba6UL,
    lo: 0x3e58be49df5d4b19UL,
  },
  {
    sl: 136,
    n: 192,
    h64: 0x15380db0a7472d78UL,
    hi: 0xcaaac6619a68e123UL,
    lo: 0x76b0abad3449f18bUL,
  },
  {
    sl: 136,
    n: 240,
    h64: 0x32eadf5d5d929354UL,
    hi: 0xc4a40fe9be20eb3fUL,
    lo: 0xe1466ff1ec3bc7c9UL,
  },
  {
    sl: 136,
    n: 241,
    h64: 0x2c12c7a191968fabUL,
    hi: 0x74bbdccafaebd8e7UL,
    lo: 0x2c12c7a191968fabUL,
  },
  {
    sl: 136,
    n: 256,
    h64: 0xc62172bb78ef1cbaUL,
    hi: 0x3da34ffbb21ed2e2UL,
    lo: 0xc62172bb78ef1cbaUL,
  },
  {
    sl: 136,
    n: 512,
    h64: 0x9f493acea110cc38UL,
    hi: 0x8676ea89b205dcfbUL,
    lo: 0x9f493acea110cc38UL,
  },
  {
    sl: 136,
    n: 1024,
    h64: 0xeafd2aba06bf4acdUL,
    hi: 0x80a6ffcdc676614dUL,
    lo: 0xeafd2aba06bf4acdUL,
  },
  {
    sl: 136,
    n: 1025,
    h64: 0xaba6f702251d035fUL,
    hi: 0xbc811e1878c2299eUL,
    lo: 0xaba6f702251d035fUL,
  },
  {
    sl: 136,
    n: 2048,
    h64: 0x64526267576478c7UL,
    hi: 0x4978692e591c8601UL,
    lo: 0x64526267576478c7UL,
  },
  {
    sl: 136,
    n: 4096,
    h64: 0x965392aef31dbacdUL,
    hi: 0x2e96aae2acdfa5c8UL,
    lo: 0x965392aef31dbacdUL,
  },
  {
    sl: 192,
    n: 0,
    h64: 0x71325b22171b088aUL,
    hi: 0x00acc924482ec1caUL,
    lo: 0x8881bd0fe9ce856cUL,
  },
  {
    sl: 192,
    n: 1,
    h64: 0x400aeefe4d4d2e14UL,
    hi: 0x95ef285f53c4109aUL,
    lo: 0x400aeefe4d4d2e14UL,
  },
  {
    sl: 192,
    n: 2,
    h64: 0x86b2895c9b0a9abaUL,
    hi: 0xbd3f53e5965e55ffUL,
    lo: 0x86b2895c9b0a9abaUL,
  },
  {
    sl: 192,
    n: 3,
    h64: 0xfdb55199ca47a6c7UL,
    hi: 0x3677748ee83aa57aUL,
    lo: 0xfdb55199ca47a6c7UL,
  },
  {
    sl: 192,
    n: 4,
    h64: 0xc15f9b59f1eff832UL,
    hi: 0x6b9405ab02a02defUL,
    lo: 0xc08b72a3a9defc50UL,
  },
  {
    sl: 192,
    n: 7,
    h64: 0x3020cea9bd1cd7eeUL,
    hi: 0x54942b3dd45c2d23UL,
    lo: 0xc41a7c8674ecc3ccUL,
  },
  {
    sl: 192,
    n: 8,
    h64: 0x7ab9dcb7e520815fUL,
    hi: 0xe75156cf62dd48beUL,
    lo: 0x62fcdd7cb17c586dUL,
  },
  {
    sl: 192,
    n: 9,
    h64: 0xbf2f473bb9525d92UL,
    hi: 0x95a75ea2a098120dUL,
    lo: 0xf20b38f9ab61e5f2UL,
  },
  {
    sl: 192,
    n: 12,
    h64: 0xe37e187a4f111d43UL,
    hi: 0x40f1318e058be8f0UL,
    lo: 0x77fe8f2b9a7a098fUL,
  },
  {
    sl: 192,
    n: 16,
    h64: 0x3bfe069e2f7b0db9UL,
    hi: 0x1df79f1642ceb203UL,
    lo: 0x4e81916eedcde634UL,
  },
  {
    sl: 192,
    n: 17,
    h64: 0xcc1d1afdd34dd66fUL,
    hi: 0xb0db2d85ec6ee438UL,
    lo: 0xadfda4866ceb489eUL,
  },
  {
    sl: 192,
    n: 32,
    h64: 0xf7edda715abd37ceUL,
    hi: 0xd18fb17879d11df8UL,
    lo: 0x1bd06d989d1834d5UL,
  },
  {
    sl: 192,
    n: 64,
    h64: 0x588df04195d7c034UL,
    hi: 0x4e523aefd883b9bdUL,
    lo: 0x774fcfc4fee88130UL,
  },
  {
    sl: 192,
    n: 96,
    h64: 0xd0c77465f73290d1UL,
    hi: 0x3efb2a94f19ef1a2UL,
    lo: 0x87023b06f5eedeffUL,
  },
  {
    sl: 192,
    n: 128,
    h64: 0x6f8c90539af87349UL,
    hi: 0x6e0a96197cdd58cbUL,
    lo: 0x7d775a141ea93827UL,
  },
  {
    sl: 192,
    n: 129,
    h64: 0xf0ab53e4f06ae840UL,
    hi: 0x0fd5406babab34cbUL,
    lo: 0x655875135d519994UL,
  },
  {
    sl: 192,
    n: 160,
    h64: 0x37e4b4cd5595f0f8UL,
    hi: 0x189e59c93b09dba6UL,
    lo: 0x3e58be49df5d4b19UL,
  },
  {
    sl: 192,
    n: 192,
    h64: 0x15380db0a7472d78UL,
    hi: 0xcaaac6619a68e123UL,
    lo: 0x76b0abad3449f18bUL,
  },
  {
    sl: 192,
    n: 240,
    h64: 0x32eadf5d5d929354UL,
    hi: 0xc4a40fe9be20eb3fUL,
    lo: 0xe1466ff1ec3bc7c9UL,
  },
  {
    sl: 192,
    n: 241,
    h64: 0x816cf4c7e5c496e1UL,
    hi: 0xd40ba6402a5a14edUL,
    lo: 0x816cf4c7e5c496e1UL,
  },
  {
    sl: 192,
    n: 256,
    h64: 0xe876c9b8aeda15b2UL,
    hi: 0xea1c1ebb62d9831aUL,
    lo: 0xe876c9b8aeda15b2UL,
  },
  {
    sl: 192,
    n: 512,
    h64: 0xe74a9e928ff844e2UL,
    hi: 0xd7c3189a0367f2f9UL,
    lo: 0xe74a9e928ff844e2UL,
  },
  {
    sl: 192,
    n: 1024,
    h64: 0x23af7468fc9a3ef1UL,
    hi: 0x7bf34fe3f4f14c01UL,
    lo: 0x23af7468fc9a3ef1UL,
  },
  {
    sl: 192,
    n: 1025,
    h64: 0x853093cea35df5f4UL,
    hi: 0x65b8999191083790UL,
    lo: 0x853093cea35df5f4UL,
  },
  {
    sl: 192,
    n: 2048,
    h64: 0x7b357000764a465eUL,
    hi: 0xa04f4006d2b53dfcUL,
    lo: 0x7b357000764a465eUL,
  },
  {
    sl: 192,
    n: 4096,
    h64: 0xa523b7dcc7bd6a13UL,
    hi: 0xff58fa416d9f9d14UL,
    lo: 0xa523b7dcc7bd6a13UL,
  },
]

///|
test "xxh3 and xxh128 match official xxHash v0.8.3 seeded vectors" {
  let data = seq_bytes(4096)
  for c in seed_cases {
    let slice = data[0:c.n]
    assert_eq(@xxhash.xxh3(slice, seed=c.seed), c.h64)
    assert_eq(@xxhash.xxh128(slice, seed=c.seed), (c.hi, c.lo))
  }
}

///|
test "xxh3 and xxh128 match official xxHash v0.8.3 custom secret vectors" {
  let data = seq_bytes(4096)
  let sec = custom_secret(192)
  for c in sec_cases {
    let slice = data[0:c.n]
    let s = sec[0:c.sl]
    assert_eq(@xxhash.xxh3_secret(slice, s), c.h64)
    assert_eq(@xxhash.xxh128_secret(slice, s), (c.hi, c.lo))
  }
}

///|
test "xxh3 streaming matches one-shot across chunk splits and reset" {
  let data = seq_bytes(1025)
  let want64 = @xxhash.xxh3(data[:], seed=0x9E37_79B1_85EB_CA87UL)
  let want128 = @xxhash.xxh128(data[:], seed=0x9E37_79B1_85EB_CA87UL)
  let steps = [1, 7, 16, 63, 64, 65, 128, 240, 241, 256, 513]
  for step in steps {
    let h64 = @xxhash.Xxh3::new(seed=0x9E37_79B1_85EB_CA87UL)
    let h128 = @xxhash.Xxh128::new(seed=0x9E37_79B1_85EB_CA87UL)
    let mut at = 0
    while at < data.length() {
      let end = if at + step < data.length() {
        at + step
      } else {
        data.length()
      }
      h64.update(data[at:end])
      h128.update(data[at:end])
      at = end
    }
    assert_eq(h64.value(), want64)
    assert_eq(h128.value(), want128)
    @spec.Hash::reset(h64)
    @spec.Hash::reset(h128)
    assert_eq(h64.value(), @xxhash.xxh3(b""[:], seed=0x9E37_79B1_85EB_CA87UL))
    assert_eq(
      h128.value(),
      @xxhash.xxh128(b""[:], seed=0x9E37_79B1_85EB_CA87UL),
    )
  }
}

///|
test "xxh3 rejects short custom secrets and implements Hash trait" {
  let short_sec = custom_secret(135)
  let mut failed64 = false
  try {
    let _ = @xxhash.xxh3_secret(b"abc"[:], short_sec[:])
  } catch {
    @spec.Broken::Size(want=136, got=135) => failed64 = true
    _ => fail("unexpected error")
  }
  assert_true(failed64)
  let mut failed128 = false
  try {
    let _ = @xxhash.xxh128_secret(b"abc"[:], short_sec[:])
  } catch {
    @spec.Broken::Size(want=136, got=135) => failed128 = true
    _ => fail("unexpected error")
  }
  assert_true(failed128)
  let h64 = @xxhash.Xxh3::new()
  assert_eq(@spec.Hash::size(h64), 8)
  assert_eq(@spec.Hash::block(h64), 64)
  @spec.Hash::write(h64, b""[:])
  assert_eq(@base16.encode(@spec.Hash::finish(h64)[:]), "2d06800538d394c2")
  let h128 = @xxhash.Xxh128::new()
  assert_eq(@spec.Hash::size(h128), 16)
  assert_eq(@spec.Hash::block(h128), 64)
  @spec.Hash::write(h128, b""[:])
  assert_eq(
    @base16.encode(@spec.Hash::finish(h128)[:]),
    "99aa06d3014798d86001c324468d497f",
  )
}
