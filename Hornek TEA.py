DELTA = 0x9e3779b9
NUM_ROUNDS = 32

def TEA_encrypt(plaintext: str, key: str):
    '''
    plaintext: string of the message
    key: key in hexidecimal
    
    returns ciphertext which is a string of hexidecimal
    '''


    plaintext_bytes = plaintext.encode("utf-8")
    key_bytes = key.encode("utf-8")
    key_counter = 0
    key_blocks = [] #list of key 32 bit block
    plaintext_blocks = [] #list of 64 bit chunks
    ciphertext_blocks = []
    

    while (key_counter < len(key_bytes)): #splits the key into four 32 bit blocks
        byte_block = key_bytes[key_counter:key_counter+4]
        byte_block = int.from_bytes(byte_block, "big")
        key_blocks.append(byte_block)
        key_counter += 4
    

    while (len(plaintext_bytes) * 8) % 64 != 0: #padding to get plaintext to be divisible by 64 bits
        plaintext_bytes += b"\x00"

    counter = 0
    index_counter = 1
    while (counter < len(plaintext_bytes)): #creates a list of each 64 bit/8 byte chunk
        plaintext_blocks.append(plaintext_bytes[counter:counter+8])
        counter += 8

    

    
    for block in plaintext_blocks:
        y = int.from_bytes(block[:4], "big") #first 32 bits
        z = int.from_bytes(block[4:], "big") #second 32 bits
        sum = 0
        round_count = 0

        while (round_count < NUM_ROUNDS):
            sum += DELTA
            y = (y + (((z<<4) + key_blocks[0]) ^ (z+sum) ^ ((z>>5) + key_blocks[1]))) & 0xFFFFFFFF
            z = (z + (((y<<4) + key_blocks[2]) ^ (y+sum) ^ ((y>>5) + key_blocks[3]))) & 0xFFFFFFFF

            round_count += 1
    
        ciphertext_blocks.append((y.to_bytes(4, "big") + z.to_bytes(4, "big")).hex())


    ciphertext = "".join(ciphertext_blocks)

    return ciphertext #returns a hex string
        


        



def TEA_decrypt(ciphertext: str, key: str):
    '''
    ciphertext: string of hexidecimals
    key: string of key

    returns string of the original decrypted plaintext

    '''




    key_bytes = key.encode("utf-8")
    key_counter = 0
    key_blocks = [] #list of key 32 bit block
    plaintext_blocks = [] #list of 64 bit chunks
    ciphertext_blocks = []
    sum = 0
    

    ciphertext_bytes = bytes.fromhex(ciphertext)


    while (key_counter < len(key_bytes)): #splits the key into four 32 bit blocks
        byte_block = key_bytes[key_counter:key_counter+4]
        byte_block = int.from_bytes(byte_block, "big")
        key_blocks.append(byte_block)
        key_counter += 4


    counter = 0
    index_counter = 1
    while (counter < len(ciphertext_bytes)): #creates a list of each 64 bit/8 byte chunk
        ciphertext_blocks.append(ciphertext_bytes[counter:counter+8])
        counter += 8
    
    

    for block in ciphertext_blocks:
        y = int.from_bytes(block[:4], "big") #first 32 bits, turns bytes to ints
        z = int.from_bytes(block[4:], "big") #second 32 bits, turns bytes to ints
        sum = DELTA<<5 & 0xFFFFFFFF
        round_count = 0
        while (round_count < NUM_ROUNDS):
            
            z = (z - (((y<<4) + key_blocks[2]) ^ (y+sum) ^ ((y>>5) + key_blocks[3]))) & 0xFFFFFFFF
            y = (y - (((z<<4) + key_blocks[0]) ^ (z+sum) ^ ((z>>5) + key_blocks[1]))) & 0xFFFFFFFF

            sum -= DELTA
            round_count += 1
    
        plaintext_blocks.append(y.to_bytes(4, "big") + z.to_bytes(4, "big")) #combines y and z back into one block, turns them from ints to bytes

    plaintext = b"".join(plaintext_blocks).rstrip(b'\x00') #removes padding
    plaintext = plaintext.decode("utf-8")
    return plaintext


def TEA_find_equivalent_key(original_key):
    '''
    Finds collisions via an equivalent key

    original_key: key in hexidecimal

    returns an equivalent key in hexidecimal
    
    '''
    key_blocks = []
    key_bytes = bytes.fromhex(original_key)
    key_counter = 0
    counter = 1

    while (key_counter < len(key_bytes)): #splits the key into four 32 bit blocks
        byte_block = key_bytes[key_counter:key_counter+4]
        byte_block = int.from_bytes(byte_block, "big")
        key_blocks.append(byte_block)
        key_counter += 4

    eKey = [key_blocks[0], key_blocks[1], key_blocks[2]^ 0x80000000, key_blocks[3]^ 0x80000000]
    eKey = "".join(block.to_bytes(4, "big").hex() for block in eKey)
    return eKey


def main():
    plaintext = input("Enter plaintext: ")
    key = input("Enter key in Hex: ")

    ciphertext = TEA_encrypt(plaintext, key)

    print("\nEncrypted Ciphertext:")
    print(ciphertext)

    print("\nDecrypted text: ")
    print(TEA_decrypt(ciphertext, key))


    print("--------------------")
    eKey = TEA_find_equivalent_key(key)

    print(f"Equivalent Key: {eKey}")

    print("\nThe ciphertext with the equivalent key: ")
    print(TEA_encrypt(plaintext, eKey))



if __name__ == "__main__":
    main()  