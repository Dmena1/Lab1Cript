import sys

def cifrado_cesar(texto, desplazamiento):
    resultado = ""
    # Ajustar el desplazamiento dentro del rango 0-25
    desplazamiento = desplazamiento % 26
    
    for char in texto:
        if 'a' <= char <= 'z':  # Solo cifrar letras minúsculas
            nuevo = (ord(char) - ord('a') + desplazamiento) % 26 + ord('a')
            resultado += chr(nuevo)
        else:
            resultado += char  # Mantener cualquier otro carácter igual
    return resultado

if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Uso: python3 cesar.py \"<texto>\" <desplazamiento>")
        sys.exit(1)
    
    texto = sys.argv[1]
    try:
        desplazamiento = int(sys.argv[2])
    except ValueError:
        print("El desplazamiento debe ser un número entero")
        sys.exit(1)
    
    print(cifrado_cesar(texto, desplazamiento))
