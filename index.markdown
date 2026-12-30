---
# Feel free to add content and custom Front Matter to this file.
# To modify the layout, see https://jekyllrb.com/docs/themes/#overriding-theme-defaults

layout: home
---

<p class="home-intro">
欢迎来到 <b>Y²</b> (a.k.a <b>cameudis</b>) 的博客！<span class="home-role">我是一个<span id="im">计算机爱好者。</span></span>
<br>
你可以在这里找到一些随机主题的技术相关或不相关文章，<span class="home-phrase">100% 人类生成。</span><span class="home-phrase">欢迎留言 （<ゝω・）☆></span>
</p>

<!-- P.S. 本站基于 Jekyll 和 Github Pages 搭建，使用 Valine 作为评论系统。 -->

<script>
  if (!matchMedia('(prefers-reduced-motion: reduce)').matches) {
    const intro = document.querySelector('#im');
    const roles = [intro.textContent, '苦逼研究生。', '鼓手。', '一个一个。'];
    let index = 0;
    let deleting = true;
    function typeRole() {
      const length = intro.textContent.length + (deleting ? -1 : 1);
      intro.textContent = roles[index].slice(0, length);
      if (length === 0) {
        index = (index + 1) % roles.length;
        deleting = false;
      } else if (length === roles[index].length) {
        deleting = true;
        setTimeout(typeRole, 2500);
        return;
      }
      setTimeout(typeRole, deleting ? 50 : 60);
    }
    setTimeout(typeRole, 2500);
  }
</script>
