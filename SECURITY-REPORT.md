# Relatório de Auditoria de Segurança

## Identificação da Vulnerabilidade 01
- **Nome:SQL Injection (Injeção de SQL) no campo de busca
- **Endpoint:/api/produtos/buscar
- **Risco:** Crítico
- **Descrição:O código está pegando o que o usuário digita na busca e jogando direto dentro de um comando SQL usando cifrão e aspas. Isso é perigoso porque permite que alguém digite comandos do banco de dados no lugar de um nome de produto, enganando o sistema para mostrar informações que deveriam estar escondidas.

- **Exploração (Passo-a-passo):Para testar, eu usei o comando ' notebook 'or 1=1 -- -- no campo de busca da API. Isso fez com que o sistema parasse de procurar um produto e me mostrasse todos os produtos

## Correção Aplicada
- **Trecho de Código Corrigido:
[HttpGet("buscar")]
public IActionResult Buscar(string nome)
{
    var resultado = _db.Produtos
        .Where(p => p.Nome.Contains(nome))
        .ToList();
    return Ok(resultado);
}


- **Explicação Técnica:Eu troquei o comando SQL manual (FromSqlRaw) por uma busca usando o LINQ do Entity Framework com o método .Where. Dessa forma, o sistema trata tudo o que o usuário digita apenas como um texto comum e não como um comando, impedindo que o banco de dados execute ordens maliciosas.

- **Teste de Verificação (Resultado):Depois da mudança, tentei usar o mesmo comando de ataque e a API não retornou nada, pois agora ela procura literalmente por um produto que tenha aquele nome estranho em vez de rodar o comando de vazar usuários.

---

## Nome: XSS Refletido (Cross-Site Scripting).
Endpoint: /busca (na View Busca/Index.cshtml)

Risco: Alto

Descrição: O sistema recebe o que o usuário digita na busca e guarda no ViewBag.Termo. O problema é que, se a página HTML mostrar esse termo direto na tela sem nenhum tipo de filtro, um invasor pode enviar um código de JavaScript no lugar de uma palavra comum. Esse código será executado no navegador de quem clicar no link

Exploração (Passo-a-passo): Para testar, eu digitei <script>alert('XSS')</script> na barra de busca. Em vez de a página apenas escrever esse texto, o navegador executou o comando e abriu uma janelinha de alerta na tela. Um hacker poderia usar isso para roubar cookies de login ou redirecionar o usuário para um site falso

Correção Aplicada
Trecho de Código Corrigido:
No arquivo Index.cshtml (dentro da pasta Views/Busca), onde o termo é exibido, deve-se garantir o uso de @:
html
<h2>Resultados para: @ViewBag.Termo</h2>

-**Explicação Técnica: A alteração feita faz com que a inserção de scripts não aconteça e com isso não apareça a caixa de alerta.

- **Teste de Verificação (Resultado): Após alteração do mesmo faz com que o navegador não interprete como script e sim como texto.


---

## Identificação da Vulnerabilidade 03
Nome: Exposição de Dados Sensíveis (Sensitive Data Exposure)

Endpoint: GET /api/usuarios/{id}

Risco: Crítico

Descrição: O sistema está configurado para buscar o usuário no banco de dados e devolver o objeto inteiro para quem fez a requisição. O problema é que esse objeto contém informações que nunca deveriam sair do servidor, como o "SenhaHash" (a senha criptografada) e o "TokenRecuperacao" (usado para trocar a senha). Se um usuário comum olhar o próprio perfil ou o de outros, ele terá acesso a esses segredos

Exploração (Passo-a-passo): Eu fiz o login na API e usei o token para acessar o meu próprio perfil através do endpoint /api/usuarios/42. Na resposta JSON que o servidor enviou, além do meu nome e e-mail, apareceram os campos senhaHash e tokenRecuperacao. Com essas informações, um atacante poderia tentar quebrar a senha ou usar o token de recuperação para sequestrar a conta

Correção Aplicada
Trecho de Código Corrigido:

 namespace NewtonSegurancaAPI.Models;

public class Usuario
{
    public int Id { get; set; }
    public string Nome { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public string SenhaHash { get; set; } = string.Empty;
    public string TokenRecuperacao { get; set; } = string.Empty;
    public string Role { get; set; } = "User";
    public List<Pedido> Pedidos { get; set; } = new();
}

public class UsuarioDTO{
    public string Nome { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;

}

 var usuario = _db.Usuarios.Find(id);
        var usuarioMin = new UsuarioDTO(){
            Nome = usuario.Nome,
            Email = usuario.Email
        }
        if (usuario == null) return NotFound();
        return Ok(UsuarioDTO);


Explicação Técnica: A vulnerabilidade ocorria pelo vazamento de abstração, onde a entidade do banco de dados era exposta diretamente na API. A correção utiliza o padrão DTO (Data Transfer Object) para filtrar os dados por meio de criação de uma nova classe, criando uma camada de separação que garante que apenas campos públicos sejam enviados ao cliente, mantendo segredos como SenhaHash protegidos no servidor.

- **Teste de Verificação (Resultado): Após Criação da nova classe o requerimento ao servirdor foi diferente chamando somente a classe usuarioDTO com isso, recuperando somente dados não sensiveis. Ao acessar /api/usuarios/42, o JSON retornado contém apenas Nome e Email. Os campos sensíveis foram removidos da resposta, confirmando a mitigação do risco de exposição.
