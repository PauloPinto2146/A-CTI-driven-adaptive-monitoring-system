import matplotlib.pyplot as plt
import argparse
import os


def bar_graph(cat, val, title="Grafico de Barras",
              label_x="cat", label_y="val", colour="skyblue",
              ymin=None, ymax=None):
    """
    Parameters:
        cat (list): labels of each bar (X)
        val (list): Numeric values of each bar (Y)
        title (str): Title of the graph
        label_x (str): axis X name
        label_y (str): axis Y name
        colour (str): Bar colour
        ymin (float): limite inferior do eixo Y (opcional)
        ymax (float): limite superior do eixo Y (opcional)
    """
    print("len(cat) = ", len(cat))
    print("len(val) = ", len(val))
    if len(cat) != len(val):
        raise ValueError("As listas 'cat' e 'val' têm de ter o mesmo tamanho.")

    plt.figure(figsize=(max(6, len(cat) * 0.8), 5))
    barras = plt.bar(cat, val, color=colour)

    # Mostrar o valor por cima de cada barra
    for barra in barras:
        altura = barra.get_height()
        plt.text(barra.get_x() + barra.get_width() / 2, altura,
                  f"{altura}", ha="center", va="bottom")

    plt.title(title)
    plt.xlabel(label_x)
    plt.ylabel(label_y)

    # Definir limites do eixo Y, se fornecidos (podem ser passados só um dos dois)
    if ymin is not None or ymax is not None:
        plt.ylim(bottom=ymin, top=ymax)

    plt.xticks(rotation=45, ha="right")
    plt.tight_layout()

    # Guardar ANTES do show() - o show() pode limpar a figura em alguns backends
    os.makedirs("./results", exist_ok=True)
    nome_ficheiro = title.replace(" ", "_").replace("(", "").replace(")", "")
    caminho = f"./results/{nome_ficheiro}.png"
    plt.savefig(caminho)
    print(f"Saved {title} in {caminho}")

    plt.show()


if __name__ == "__main__":
    """
    Exemplo de uso (arrays passados como strings separadas por vírgula):

    py grapher.py --cat "no_malware_no_traffic,no_malware_traffic1,no_malware_traffic2,no_malware_traffic3" --val "0.69,0.35,0.44,0.39" --title "CPU comparison (All monitoring)" --label_x "CPU usage" --label_y "Percentage" --ymin 0 --ymax 50
    """
    parser = argparse.ArgumentParser(description="Gera um gráfico de barras a partir de listas.")
    parser.add_argument("--cat", required=True,
                         help="Categorias separadas por vírgula, ex: 'A,B,C'")
    parser.add_argument("--val", required=True,
                         help="Valores separados por vírgula, ex: '1.2,3.4,5.6'")
    parser.add_argument("--title", default="Grafico de Barras", help="Título do gráfico")
    parser.add_argument("--label_x", default="cat", help="Nome do eixo X")
    parser.add_argument("--label_y", default="val", help="Nome do eixo Y")
    parser.add_argument("--colour", default="skyblue", help="Cor das barras")
    parser.add_argument("--ymin", type=float, default=None, help="Limite inferior do eixo Y")
    parser.add_argument("--ymax", type=float, default=None, help="Limite superior do eixo Y")

    args = parser.parse_args()

    cat = [c.strip() for c in args.cat.split(",")]
    val = [float(v.strip()) for v in args.val.split(",")]

    bar_graph(cat, val, args.title, args.label_x, args.label_y, args.colour,
              args.ymin, args.ymax)