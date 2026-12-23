-- Corrects the requirement text and roles of nine shipped framework packs against their official
-- sources: lists put back under the sentence that introduces them (DORA, AI Act, CRA), two CCPA
-- sections that carried the text of another section, page footers and wrapped headings removed
-- (CCPA, KVKK), four DORA roles, and small typing errors. Workspaces that activated one of these
-- packs before this release hold copies with the earlier text and content digest. Update only
-- unchanged shipped copies (matching origin, digest and entry count); leave custom packs and any
-- other copy untouched. Identifiers, mappings, evidence and answers do not change.
WITH pack_updates(framework, edition, entry_count, old_digest, new_digest) AS (
    VALUES
        (
            'ccpa-cpra',
            '2026',
            81,
            '2059bb0f076a1ee0af875a1e4733ad9057ab67f463754275cf4a9ea150178b5e',
            'b51e19b151753fc2b31c82c26c5fec5126323f9d8484c7ef067120874aeeff55'
        ),
        (
            'cmmc',
            '2.0-32cfr170',
            166,
            'ba26f93d839764f2f629b443b3c82a26740341e21cb2eb50a2c816ecb6746c32',
            'f782315a6f741d2d1b113957e0cd01a8d6ea5fb1edca74b0165bba5287af37d6'
        ),
        (
            'eu-ai-act',
            '2024-1689-2026-07-27',
            195,
            'b48cba5f74c90183b8d64b805d2b81a007dc3e27499ac69e69009d5b76c90a64',
            '9d505d3dd432174d1c4e8d8a068bd8ae840f9f84c794f23071a74d9c5529f198'
        ),
        (
            'eu-cra',
            '2024-2847',
            128,
            '34def6b6e8b95e937ac0ed46cfe41e4ee8c98d6e2bf47297e6dff5468ac1b6e5',
            '2145e386edbb80954e687ea5f2e79fa42543c2a86df088caecf383b158ee9f5d'
        ),
        (
            'eu-dora',
            '2022-2554-l2-2024-2025',
            195,
            '0b7136684c42cfc1c828856f7b217108c70fed9a3728c6e274fe7026d6739fea',
            '571e202a70ac3851b2cbd5c8c8ec41b2f7771852058031fced2c7674e986a64d'
        ),
        (
            'fr-hds',
            '2.0',
            31,
            '021b3d3281e1a76ff710b05770542bdf2cc857dfecae5bd9e634309b21acd012',
            '010ef36e505a4a161e3f4975fb41df4eb2a132b6e3abb29c8416a551b9f863f9'
        ),
        (
            'nydfs-500',
            '23nycrr500-2023',
            91,
            'aee4e5759b435bfeda4aa4e3afb6d8614f8b7224661df933b5817542aff55fba',
            '0bf7652eaa492be389d74ea5d2f8cea48cb976309a4cc1d3480d0a79c427e411'
        ),
        (
            'tr-big-rehberi',
            '1.1-2026-03',
            741,
            '96fd1151ad1937c47f58bf846e694e148a37dae4558db819602da5cc16263976',
            '99269ad67f24dab39c37843fd5adeaae0f5088c06e219dbd74f24bc287aa9d3f'
        ),
        (
            'tr-kvkk',
            '6698-2024',
            69,
            '89982dae0d27a07dd5d0287db0cb064b4ad1156565b29e9f2a799c2ab05395f1',
            'b2068093c4b059f76a521f0e5187f936023eb73e9543a7506cfb1ff68bb92595'
        )
),
descriptions(framework, edition, identifier, description) AS (
    VALUES
        (
            'ccpa-cpra',
            '2026',
            'CIV-1798.110',
            '(a) A consumer shall have the right to request that a business that collects personal information about the consumer disclose to the consumer the following: (1) The categories of personal information it has collected about that consumer. (2) The categories of sources from which the personal information is collected. (3) The business or commercial purpose for collecting, selling, or sharing personal information. (4) The categories of third parties to whom the business discloses personal information. (5) The specific pieces of personal information it has collected about that consumer. (b) A business that collects personal information about a consumer shall disclose to the consumer, pursuant to subparagraph (B) of paragraph (3) of subdivision (a) of Section 1798.130, the information specified in subdivision (a) upon receipt of a verifiable consumer request from the consumer, provided that a business shall be deemed to be in compliance with paragraphs (1) to (4), inclusive, of subdivision (a) to the extent that the categories of information and the business or commercial purpose for collecting, selling, or sharing personal information it would be required to disclose to the consumer pursuant to paragraphs (1) to (4), inclusive, of subdivision (a) is the same as the information it has disclosed pursuant to paragraphs (1) to (4), inclusive, of subdivision (c). (c) A business that collects personal information about consumers shall disclose, pursuant to subparagraph (B) of paragraph (5) of subdivision (a) of Section 1798.130: (1) The categories of personal information it has collected about consumers. (2) The categories of sources from which the personal information is collected. (3) The business or commercial purpose for collecting, selling, or sharing personal information. (4) The categories of third parties to whom the business discloses personal information. […]'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CIV-1798.115',
            '(a) A consumer shall have the right to request that a business that sells or shares the consumer’s personal information, or that discloses it for a business purpose, disclose to that consumer: (1) The categories of personal information that the business collected about the consumer. (2) The categories of personal information that the business sold or shared about the consumer and the categories of third parties to whom the personal information was sold or shared, by category or categories of personal information for each category of third parties to whom the personal information was sold or shared. (3) The categories of personal information that the business disclosed about the consumer for a business purpose and the categories of persons to whom it was disclosed for a business purpose. (b) A business that sells or shares personal information about a consumer, or that discloses a consumer’s personal information for a business purpose, shall disclose, pursuant to paragraph (4) of subdivision (a) of Section 1798.130, the information specified in subdivision (a) to the consumer upon receipt of a verifiable consumer request from the consumer. (c) A business that sells or shares consumers’ personal information, or that discloses consumers’ personal information for a business purpose, shall disclose, pursuant to subparagraph (C) of paragraph (5) of subdivision (a) of Section 1798.130: (1) The category or categories of consumers’ personal information it has sold or shared, or if the business has not sold or shared consumers’ personal information, it shall disclose that fact. (2) The category or categories of consumers’ personal information it has disclosed for a business purpose, or if the business has not disclosed consumers’ personal information for a business purpose, it shall disclose that fact. […]'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CIV-1798.121',
            '(a) A consumer shall have the right, at any time, to direct a business that collects sensitive personal information about the consumer to limit its use of the consumer’s sensitive personal information to that use which is necessary to perform the services or provide the goods reasonably expected by an average consumer who requests those goods or services, to perform the services set forth in paragraphs (2), (4), (5), and (8) of subdivision (e) of Section 1798.140, and as authorized by regulations adopted pursuant to subparagraph (C) of paragraph (18) of subdivision (a) of Section 1798.185. A business that uses or discloses a consumer’s sensitive personal information for purposes other than those specified in this subdivision shall provide notice to consumers, pursuant to subdivision (a) of Section 1798.135, that this information may be used, or disclosed to a service provider or contractor, for additional, specified purposes and that consumers have the right to limit the use or disclosure of their sensitive personal information. (b) A business that has received direction from a consumer not to use or disclose the consumer’s sensitive personal information, except as authorized by subdivision (a), shall be prohibited, pursuant to paragraph (4) of subdivision (c) of Section 1798.135, from using or disclosing the consumer’s sensitive personal information for any other purpose after its receipt of the consumer’s direction unless the consumer subsequently provides consent for the use or disclosure of the consumer’s sensitive personal information for additional purposes. (c) A service provider or contractor that assists a business in performing the purposes authorized by subdivision (a) may not use the sensitive personal information after it has received instructions from the business and to the extent it has actual knowledge that the personal information is sensitive personal information for any other purpose. […]'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CIV-1798.125',
            '(a) (1) A business shall not discriminate against a consumer because the consumer exercised any of the consumer’s rights under this title, including, but not limited to, by: (A) Denying goods or services to the consumer. (B) Charging different prices or rates for goods or services, including through the use of discounts or other benefits or imposing penalties. (C) Providing a different level or quality of goods or services to the consumer. (D) Suggesting that the consumer will receive a different price or rate for goods or services or a different level or quality of goods or services. (E) Retaliating against an employee, applicant for employment, or independent contractor, as defined in subparagraph (A) of paragraph (2) of subdivision (m) of Section 1798.145, for exercising their rights under this title. (2) Nothing in this subdivision prohibits a business, pursuant to subdivision (b), from charging a consumer a different price or rate, or from providing a different level or quality of goods or services to the consumer, if that difference is reasonably related to the value provided to the business by the consumer’s data. (3) This subdivision does not prohibit a business from offering loyalty, rewards, premium features, discounts, or club card programs consistent with this title. (b) (1) A business may offer financial incentives, including payments to consumers as compensation, for the collection of personal information, the sale or sharing of personal information, or the retention of personal information. A business may also offer a different price, rate, level, or quality of goods or services to the consumer if that price or difference is reasonably related to the value provided to the business by the consumer’s data. (2) A business that offers any financial incentives pursuant to this subdivision, shall notify consumers of the financial incentives pursuant to Section 1798.130. […]'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CIV-1798.135',
            '(a) A business that sells or shares consumers’ personal information or uses or discloses consumers’ sensitive personal information for purposes other than those authorized by subdivision (a) of Section 1798.121 shall, in a form that is reasonably accessible to consumers: (1) Provide a clear and conspicuous link on the business’ internet homepages, titled “Do Not Sell or Share My Personal Information,” to an internet web page that enables a consumer, or a person authorized by the consumer, to opt out of the sale or sharing of the consumer’s personal information. (2) Provide a clear and conspicuous link on the business’ internet homepages, titled “Limit the Use of My Sensitive Personal Information,” that enables a consumer, or a person authorized by the consumer, to limit the use or disclosure of the consumer’s sensitive personal information to those uses authorized by subdivision (a) of Section 1798.121. (3) At the business’ discretion, utilize a single, clearly labeled link on the business’ internet homepages, in lieu of complying with paragraphs (1) and (2), if that link easily allows a consumer to opt out of the sale or sharing of the consumer’s personal information and to limit the use or disclosure of the consumer’s sensitive personal information. (4) In the event that a business responds to opt-out requests received pursuant to paragraph (1), (2), or (3) by informing the consumer of a charge for the use of any product or service, present the terms of any financial incentive offered pursuant to subdivision (b) of Section 1798.125 for the retention, use, sale, or sharing of the consumer’s personal information. […]'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CCR-7002',
            '(a) In accordance with Civil Code section 1798.100, subdivision (c), a business’s collection, use, retention, and/or sharing of a consumer’s personal information shall be reasonably necessary and proportionate to achieve: (1) The purpose(s) for which the personal information was collected or processed, which shall comply with the requirements set forth in subsection (b); or (2) Another disclosed purpose that is compatible with the context in which the personal information was collected, which shall comply with the requirements set forth in subsection (c). (b) The purpose(s) for which the personal information was collected or processed shall be consistent with the reasonable expectations of the consumer(s) whose personal information is collected or processed. The consumer’s (or consumers’) reasonable expectations concerning the purpose for which their personal information will be collected or processed shall be based on the following: (1) The relationship between the consumer(s) and the business. For example, if the consumer is intentionally interacting with the business on its website to purchase a good or service, the consumer likely expects that the purpose for collecting or processing the personal information is to provide that good or service. By contrast, for example, the consumer of a business’s mobile flashlight application would not expect the business to collect the consumer’s geolocation information to provide the flashlight service. (2) The type, nature, and amount of personal information that the business plans to collect or process. For example, if a business’s mobile communication application requests access to the consumer’s contact list in order to call a specific individual, the consumer who is providing their contact list likely expects that the purpose of the business’s use of that contact list will be to connect the consumer with the specific contact they selected. […]'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CCR-7003',
            '(a) Disclosures and communications to consumers shall be easy to read and understandable to consumers. For example, they shall use plain, straightforward language and avoid technical or legal jargon. (b) Disclosures required under Article 2 shall also: (1) Use a format that makes the disclosure readable, including on smaller screens, if applicable. (2) Be available in the languages in which the business in its ordinary course provides contracts, disclaimers, sale announcements, and other information to consumers in California. (3) Be reasonably accessible to consumers with disabilities. For notices provided online, the business shall follow generally recognized industry standards, such as the Web Content Accessibility Guidelines, version 2.1 of June 5, 2018, from the World Wide Web Consortium, incorporated herein by reference. In other contexts, the business shall provide information on how a consumer with a disability may access the policy in an alternative format. (c) For websites, a conspicuous link required under the CCPA or these regulations shall appear in a similar manner as other similarly-posted links used by the business on its homepage(s). For example, the business shall use a font size and color that is at least the approximate size or color as other links next to it that are used by the business on any internet webpage where personal information is collected. (d) For mobile applications, a conspicuous link shall be included in the business’s privacy policy, which must be accessible through the mobile application’s platform page or download page. It must also be accessible through a link within the application, such as through the application’s settings menu.'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CCR-7004',
            '(a) Except as expressly allowed by the CCPA and these regulations, businesses shall design and implement methods for submitting CCPA requests and obtaining consumer consent that incorporate the following principles: (1) Easy to understand. The methods shall use language that is easy for consumers to read and understand. When applicable, they shall comply with the requirements for disclosures to consumers set forth in section 7003. (2) Symmetry in choice. The path for a consumer to exercise a more privacy-protective option shall not be longer or more difficult or time-consuming than the path to exercise a less privacy-protective option because that would impair or interfere with the consumer’s ability to make a choice. Illustrative examples and requirements follow. (A) It is not symmetrical when a business’s process for submitting a request to opt-out of sale/sharing requires more steps than that business’s process for opting-in to the sale of personal information. For example, the number of steps for submitting a request to opt-out of sale/sharing as measured from when the consumer clicks on the “Do Not Sell or Share My Personal Information” link to completion of the request should be the same or fewer than the number of steps for submitting a request to opt-in to the sale of personal information where the business offers a link for consumers to learn more about opting-in to the business’s sale or sharing of their personal information. (B) A choice to opt-in to the sale of personal information that provides only the two options, “Yes” and “Ask me later,” is not equal or symmetrical because there is no option to decline the opt-in. “Ask me later” implies that the consumer has not declined but delayed the decision and that the business will continue to ask the consumer to opt-in. Framing the consumer’s options in this manner impairs the consumer’s ability to make a choice. […]'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CCR-7011',
            '(a) The purpose of the privacy policy is to provide consumers with a comprehensive description of a business’s online and offline information practices. It shall also inform consumers about the rights they have regarding their personal information and provide any information necessary for them to exercise those rights. (b) The privacy policy shall comply with section 7003, subsections (a) and (b). (c) The privacy policy shall be available in a format that allows a consumer to print it out as a document. (d) The privacy policy shall be posted online and accessible through a conspicuous link that complies with section 7003, subsections (c) and (d), using the word “privacy” on the business’s website homepage(s) or on the download or landing page of a mobile application. If the business has a California-specific description of consumers’ privacy rights on its website, then the privacy policy shall be included in that description. A business that does not operate a website shall make the privacy policy conspicuously available to consumers. A mobile application must also include a link to the privacy policy in the application’s settings menu. (e) The privacy policy shall include the following information: (1) A comprehensive description of the business’s online and offline information practices, which includes the following: (A) Identification of the categories of personal information the business has collected about consumers in the preceding 12 months. The categories shall be described using the specific terms set forth in Civil Code section 1798.140, subdivisions (v)(1)(A) – (K) and (ae)(1) – (2). To the extent that the business has discretion in its description, the business shall describe the category in a manner that provides consumers a meaningful understanding of the information being collected. (B) Identification of the categories of sources from which the personal information is collected. […]'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CCR-7012',
            '(a) The purpose of the Notice at Collection is to provide consumers with timely notice, at or before the point of collection, about the categories of personal information to be collected from them, the purposes for which the personal information is collected or used, and whether that information is sold or shared, so that consumers have a tool to exercise meaningful control over the business’s use of their personal information. For example, upon receiving the Notice at Collection, the consumer can use the information in the notice as a tool to choose whether to engage with the business, or to direct the business not to sell or share their personal information and to limit the use and disclosure of their sensitive personal information. (b) The Notice at Collection shall comply with section 7003, subsections (a) and (b). (c) The Notice at Collection shall be made readily available where consumers will encounter it at or before the point of collection of any personal information. Illustrative examples follow. (1) When a business collects consumers’ personal information online, it may post a conspicuous link to the notice on the introductory page of the business’s website and on all webpages where personal information is collected. (2) When a business collects consumers’ personal information through a webform, it may post a conspicuous link to the notice in close proximity to the fields in which the consumer inputs their personal information, or in close proximity to the button by which the consumer submits their personal information to the business. (3) When a business collects personal information through a mobile application, it may provide a link to the notice on the mobile application’s download page and within the application, such as through the application’s settings menu. […]'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CCR-7013',
            '(a) The purpose of the Notice of Right to Opt-out of Sale/Sharing is to inform consumers of their right to direct a business that sells or shares their personal information to stop selling or sharing their personal information and to provide them with the opportunity to exercise that right. The purpose of the “Do Not Sell or Share My Personal Information” link is to immediately effectuate the consumer’s right to opt-out of sale/sharing, or in the alternative, direct the consumer to the Notice of Right to Opt-out of Sale/Sharing. Accordingly, clicking the business’s “Do Not Sell or Share My Personal Information” link will either have the immediate effect of opting the consumer out of the sale or sharing of personal information or lead the consumer to a webpage where the consumer can learn about and make that choice. (b) The Notice of Right to Opt-out of Sale/Sharing shall comply with section 7003, subsections (a) and (b). (c) The “Do Not Sell or Share My Personal Information” link shall be a conspicuous link that complies with section 7003, subsections (c) and (d) and is located at either the header or footer of the business’s internet homepage(s). (d) In lieu of posting the “Do Not Sell or Share My Personal Information” link, a business may provide the Alternative Opt-out Link in accordance with section 7015 or process opt-out preference signals in a frictionless manner in accordance with section 7025, subsections (f) and (g). The business must still post a Notice of Right to Opt-out of Sale/Sharing in accordance with these regulations. (e) A business that sells or shares the personal information of consumers shall provide the Notice of Right to Opt-out of Sale/Sharing to consumers as follows: (1) A business shall post the Notice of Right to Opt-out of Sale/Sharing on the internet webpage to which the consumer is directed after clicking on the “Do Not Sell or Share My Personal Information” link. […]'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CCR-7014',
            '(a) The purpose of the Notice of Right to Limit is to inform consumers of their right to limit a business’s use and disclosure of their sensitive personal information and to provide them with the opportunity to exercise that right. The purpose of the “Limit the Use of My Sensitive Personal Information” link is to immediately effectuate the consumer’s right to limit, or in the alternative, direct the consumer to the Notice of Right to Limit. Accordingly, clicking the business’s “Limit the Use of My Sensitive Personal Information” link will either have the immediate effect of limiting the use and disclosure of the consumer’s sensitive personal information or lead the consumer to a webpage where the consumer can learn about and make that choice. (b) The Notice of Right to Limit shall comply with section 7003, subsections (a) and (b). (c) The “Limit the Use of My Sensitive Personal Information” link shall be a conspicuous link that complies with section 7003, subsections (c) and (d), and is located at either the header or footer of the business’s internet homepage(s). (d) In lieu of posting the “Limit the Use of My Sensitive Personal Information” link, a business may provide the Alternative Opt-out Link in accordance with section 7015. The business shall still post a Notice of Right to Limit in accordance with these regulations. (e) A business that uses or discloses a consumer’s sensitive personal information for purposes other than those specified in section 7027, subsection (m), shall provide the Notice of Right to Limit to consumers as follows: (1) A business shall post the Notice of Right to Limit on the internet webpage to which the consumer is directed after clicking on the “Limit the Use of My Sensitive Personal Information” link. […]'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CCR-7020',
            '(a) A business that operates exclusively online and has a direct relationship with a consumer from whom it collects personal information shall only be required to provide an email address for submitting requests to delete, requests to correct, and requests to know. (b) A business that does not fit the description in subsection (a) shall provide two or more designated methods for submitting requests to delete, requests to correct, and requests to know. One of those methods must be a toll-free telephone number. If the business maintains an internet website, one of the methods for submitting these requests shall be through its website, such as through a webform. Other methods for submitting requests to delete, requests to correct, and requests to know may include, but are not limited to, a designated email address, a form submitted in person, and a form submitted through the mail. (c) A business shall consider the methods by which it primarily interacts with consumers when determining which methods to provide for submitting requests to delete, requests to correct, and requests to know. If the business interacts with consumers in person, the business shall consider providing an in-person method such as a printed form the consumer can directly submit or send by mail, a tablet or computer portal that allows the consumer to complete and submit an online form, or a telephone with which the consumer can call the business’s toll-free number. (d) A business may use a two-step process for online requests to delete where the consumer must first, submit the request to delete and then second, separately confirm that they want their personal information deleted provided that the business otherwise complies with section 7004. […]'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CCR-7021',
            '(a) No later than 10 business days after receiving a request to delete, request to correct, request to know, request to access ADMT, or request to appeal ADMT, a business shall confirm receipt of the request and provide information about how the business will process the request. The information provided shall describe in general the business’s verification process and when the consumer should expect a response, except in instances where the business has already granted or denied the request. The confirmation may be given in the same manner in which the request was received. For example, if the request is made over the phone, the confirmation may be given orally during the phone call. (b) Businesses shall respond to a request to delete, request to correct, request to know, request to access ADMT, and request to appeal ADMT no later than 45 calendar days after receipt of the request. The 45-day period will begin on the day that the business receives the request, regardless of time required to verify the request. If the business cannot verify the consumer within the 45-day time period, the business may deny the request. If necessary, businesses may take up to an additional 45 calendar days to respond to the consumer’s request, for a maximum total of 90 calendar days from the day the request is received, provided that the business provides the consumer with notice and an explanation of the reason that the business will take more than 45 days to respond to the request.'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CCR-7022',
            '(a) For requests to delete, if a business cannot verify the identity of the requestor pursuant to the regulations set forth in Article 5, the business may deny the request to delete. The business shall inform the requestor that their identity cannot be verified. (b) A business shall comply with a consumer’s request to delete their personal information by doing all of the following: (1) Permanently and completely erasing the personal information from its existing systems except archived or backup systems, deidentifying the personal information, or aggregating the consumer information. (2) Notifying the business’s service providers or contractors of the need to delete from their records the consumer’s personal information that they collected pursuant to their written contract with the business, or if enabled to do so by the service provider or contractor, the business shall delete the personal information that the service provider or contractor collected pursuant to their written contract with the business. (3) Notifying all third parties to whom the business has sold or shared the personal information of the need to delete the consumer’s personal information unless this proves impossible or involves disproportionate effort. If a business claims that notifying some or all third parties would be impossible or would involve disproportionate effort, the business shall provide the consumer a detailed explanation that includes enough facts to give a consumer a meaningful understanding as to why the business cannot notify all third parties. The business shall not simply state that notifying all third parties is impossible or would require disproportionate effort. […]'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CCR-7026',
            '(a) A business that sells or shares personal information shall provide two or more designated methods for submitting requests to opt-out of sale/sharing. A business shall consider the methods by which it interacts with consumers, the manner in which the business collects the personal information that it makes available to third parties, available technology, and ease of use by the consumer when determining which methods consumers may use to submit requests to opt-out of sale/sharing. At least one method offered shall reflect the manner in which the business primarily interacts with the consumer. Illustrative examples follow. (1) A business that collects personal information from consumers online shall, at a minimum, allow consumers to submit requests to opt-out of sale/sharing through an opt-out preference signal and at least one of the following methods: an interactive form accessible via the “Do Not Sell or Share My Personal Information” link, the Alternative Opt-out Link, or the business’s privacy policy if the business processes an opt-out preference signal in a frictionless manner. (2) A business that interacts with consumers in person and online may provide an in-person method for submitting requests to opt-out of sale/sharing in addition to the opt-out preference signal. (3) Other methods for submitting requests to opt-out of the sale/sharing include, but are not limited to, a toll-free phone number, a designated email address, a form submitted in person, and a form submitted through the mail. (4) A notification or tool regarding cookies, such as a cookie banner or cookie controls, is not by itself an acceptable method for submitting requests to opt-out of sale/sharing because cookies concern the collection of personal information and not the sale or sharing of personal information. An acceptable method for submitting requests to opt-out of sale/sharing must address the sale and sharing of personal information. […]'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CCR-7028',
            '(a) Requests to opt-in to sale or sharing of personal information and requests to opt-in to the use and disclosure of sensitive personal information shall use a two-step opt-in process whereby the consumer shall first, clearly request to opt-in and then second, separately confirm their choice to opt-in. (b) If a consumer who has opted-out of the sale or sharing of their personal information initiates a transaction or attempts to use a product or service that requires the sale or sharing of their personal information, the business may inform the consumer that the transaction, product, or service requires the sale or sharing of their personal information and provide instructions on how the consumer can provide consent to opt-in to the sale or sharing of their personal information. The business shall comply with section 7004 when obtaining the consumer’s consent. (c) If a consumer who has exercised their right to limit initiates a transaction or attempts to use a product or service that requires the use or disclosure of sensitive personal information for purposes other than those set forth in section 7027, subsection (m), the business may inform the consumer that the transaction, product, or service requires the use or disclosure of sensitive personal information for additional purposes and provide instructions on how the consumer can provide consent for the business to use or disclose sensitive personal information for those additional purposes. The business shall comply with section 7004 when obtaining the consumer’s consent.'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CCR-7051',
            '(a) The contract required by the CCPA for service providers and contractors shall: (1) Prohibit the service provider or contractor from selling or sharing personal information it collects pursuant to the written contract with the business. (2) Identify the specific business purpose(s) for which the service provider or contractor is processing personal information pursuant to the written contract with the business, and specify that the business is disclosing the personal information to the service provider or contractor only for the limited and specified business purpose(s) set forth within the contract. The business purpose(s) shall not be described in generic terms, such as referencing the entire contract generally. The description shall be specific. (3) Prohibit the service provider or contractor from retaining, using, or disclosing the personal information that it collected pursuant to the written contract with the business for any purpose other than the business purpose(s) specified in the contract or as otherwise permitted by the CCPA and these regulations. (4) Prohibit the service provider or contractor from retaining, using, or disclosing the personal information that it collected pursuant to the written contract with the business outside the direct business relationship between the service provider or contractor and the business, unless expressly permitted by the CCPA or these regulations. For example, a service provider or contractor shall be prohibited from combining or updating personal information that it collected pursuant to the written contract with the business with personal information that it received from another source or collected from its own interaction with the consumer, unless expressly permitted by the CCPA or these regulations. […]'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CCR-7053',
            '(a) A business that sells or shares a consumer’s personal information with a third party shall enter into an agreement with the third party that: (1) Identifies the limited and specified purpose(s) for which the personal information is made available to the third party. The purpose(s) shall not be described in generic terms, such as referencing the entire contract generally. The description shall be specific. (2) Specifies that the business is making the personal information available to the third party only for the limited and specified purpose(s) set forth within the contract and requires the third party to use it only for that limited and specified purpose(s). (3) Requires the third party to comply with all applicable sections of the CCPA and these regulations, including—with respect to the personal information that the business makes available to the third party—providing the same level of privacy protection as required of businesses by the CCPA and these regulations. For example, the contract may require the third party to comply with a consumer’s request to opt-out of sale/sharing forwarded to it by a first-party business and to implement reasonable security procedures and practices appropriate to the nature of the personal information to protect the personal information from unauthorized or illegal access, destruction, use, modification, or disclosure in accordance with Civil Code section 1798.81.5. (4) Grants the business the right—with respect to the personal information that the business makes available to the third party—to take reasonable and appropriate steps to ensure that the third party uses it in a manner consistent with the business’s obligations under the CCPA and these regulations. For example, the business may require the third party to attest that it treats the personal information the business made available to it in the same manner that the business is obligated to treat it under the CCPA and these regulations. […]'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CCR-7061',
            '(a) If a business maintains a password-protected account with the consumer, the business may verify the consumer’s identity through the business’s existing authentication practices for the consumer’s account, provided that the business follows the requirements in section 7060. The business shall also require a consumer to re-authenticate themselves before deleting, correcting, or disclosing the consumer’s data. (b) If a business suspects fraudulent or malicious activity on or from the password-protected account, the business shall not comply with a consumer’s request to delete, request to correct, or request to know until further verification procedures determine that the consumer request is authentic and the consumer making the request is the person about whom the business has collected information. The business may use the procedures set forth in section 7062 to further verify the identity of the consumer.'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CCR-7063',
            '(a) When a consumer uses an authorized agent to submit a request to delete, request to correct, or a request to know, a business may require the authorized agent to provide proof that the consumer gave the agent signed permission to submit the request. The business may also require the consumer to do either of the following: (1) Verify their own identity directly with the business. (2) Directly confirm with the business that they provided the authorized agent permission to submit the request. However, businesses shall not require the consumer to resubmit their request in their individual capacity. (b) Subsection (a) does not apply when a consumer has provided the authorized agent with power of attorney pursuant to Probate Code sections 4121 to 4130. A business shall not require power of attorney in order for a consumer to use an authorized agent to act on their behalf. (c) An authorized agent shall implement and maintain reasonable security procedures and practices to protect the consumer’s information. (d) An authorized agent shall not use a consumer’s personal information, or any information collected from or about the consumer, for any purposes other than to fulfill the consumer’s requests, verification, or fraud prevention.'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CCR-7070',
            '(a) Process for Opting-In to Sale or Sharing of Personal Information (1) A business that has actual knowledge that it sells or shares the personal information of a consumer less than the age of 13 shall establish, document, and comply with a reasonable method for determining that the person consenting to the sale or sharing of the personal information about the child is the parent or guardian of that child. This consent to the sale or sharing of personal information is in addition to any verifiable parental consent required under COPPA. (2) Methods that are reasonably calculated to ensure that the person providing consent is the child’s parent or guardian include, but are not limited to: (A) Providing a consent form to be signed by the parent or guardian under penalty of perjury and returned to the business by postal mail, facsimile, or electronic scan; (B) Requiring a parent or guardian, in connection with a monetary transaction, to use a credit card, debit card, or other online payment system that provides notification of each discrete transaction to the primary account holder; (C) Having a parent or guardian call a toll-free telephone number staffed by trained personnel; (D) Having a parent or guardian connect to trained personnel via video-conference; (E) Having a parent or guardian communicate in person with trained personnel; and (F) Verifying a parent or guardian’s identity by checking a form of government-issued identification against databases of such information, as long as the parent or guardian’s identification is deleted by the business from its records promptly after such verification is complete. (b) When a business receives consent to the sale or sharing of personal information pursuant to subsection (a), the business shall inform the parent or guardian of the right to opt-out of sale/sharing and of the process for doing so on behalf of their child pursuant to section 7026, subsections (a) – (f). […]'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CCR-7072',
            '(a) A business subject to sections 7070 and/or 7071 shall include a description of the processes set forth in those sections in its privacy policy. (b) A business that exclusively targets offers of goods or services directly to consumers under 16 years of age and does not sell or share the personal information without the consent of consumers at least 13 years of age and less than 16 years of age, or the consent of their parent or guardian for consumers under 13 years of age, is not required to provide the Notice of Right to Opt-out of Sale/Sharing.'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CCR-7081',
            '(a) A business offering a price or service difference subject to Civil Code section 1798.125 shall use and document a reasonable and good-faith method for calculating the value of the consumer’s data. The business shall consider one or more of the following: (1) The marginal value to the business of the sale, collection, or deletion of a consumer’s data. (2) The average value to the business of the sale, collection, or deletion of a consumer’s data. (3) The aggregate value to the business of the sale, collection, or deletion of consumers’ data divided by the total number of consumers. (4) Revenue generated by the business from sale, collection, or retention of consumers’ personal information. (5) Expenses related to the sale, collection, or retention of consumers’ personal information. (6) Expenses related to the offer, provision, or imposition of any financial incentive or price or service difference. (7) Profit generated by the business from sale, collection, or retention of consumers’ personal information. (8) Any other practical and reasonably reliable method of calculation used in good faith. (b) For the purpose of calculating the value of consumer data, a business may consider the value to the business of the data of all natural persons in the United States and not just consumers.'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CCR-7102',
            '(a) A business that knows or reasonably should know that it, alone or in combination, buys, receives for the business’s commercial purposes, sells, shares, or otherwise makes available for commercial purposes the personal information of 10,000,000 or more consumers in a calendar year shall: (1) Compile the following metrics for the previous calendar year: (A) The number of requests to delete that the business received, complied with in whole or in part, and denied; (B) The number of requests to correct that the business received, complied with in whole or in part, and denied; (C) The number of requests to know that the business received, complied with in whole or in part, and denied; (D) The number of requests to access ADMT that the business received, complied with in whole or in part, and denied; (E) The number of requests to opt-out of sale/sharing that the business received, complied with in whole or in part, and denied; (F) The number of requests to limit that the business received, complied with in whole or in part, and denied; (G) The number of requests to opt-out of ADMT that the business received, complied with in whole or in part, and denied; and (H) The median or mean number of days within which the business substantively responded to requests to delete, requests to correct, requests to know, requests to opt-out of sale/sharing, and requests to limit. (2) Disclose, by July 1 of every calendar year, the information compiled in subsection (a)(1) within their privacy policy or posted on their website and accessible from a link included in their privacy policy. In its disclosure, a business may choose to disclose the number of requests that it denied in whole or in part because the request was not verifiable, was not made by a consumer, called for information exempt from disclosure, or was denied on other grounds. […]'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CCR-7120',
            '(a) Every business whose processing of consumers’ personal information presents significant risk to consumers’ security as set forth in subsection (b) must complete a cybersecurity audit. (b) A business’s processing of consumers’ personal information presents significant risk to consumers’ security if any of the following is true: (1) The business meets the threshold set forth in Civil Code section 1798.140, subdivision (d)(1)(C), in the preceding calendar year; or (2) The business meets the threshold set forth in Civil Code section 1798.140, subdivision (d)(1)(A); and (A) Processed the personal information of 250,000 or more consumers or households in the preceding calendar year; or (B) Processed the sensitive personal information of 50,000 or more consumers in the preceding calendar year.'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CCR-7122',
            '(a) Every business required to complete a cybersecurity audit pursuant to this Article must do so using a qualified, objective, independent professional (“auditor”) using procedures and standards accepted in the profession of auditing, such as procedures and standards provided or adopted by the American Institute of Certified Public Accountants, the Public Company Accountability Oversight Board, the Information Systems Audit and Control Association, or the International Organization for Standardization. (1) To be qualified, an auditor must have knowledge of cybersecurity and how to audit a business’s cybersecurity program. (2) The auditor may be internal or external to the business but must exercise objective and impartial judgment on all issues within the scope of the cybersecurity audit, must be free to make decisions and assessments without influence by the business being audited, including the business’s owners, managers, or employees; and must not participate in activities that may compromise the auditor’s independence. For example, the auditor must not participate in business activities that the auditor may assess in the current or subsequent cybersecurity audits, including developing procedures, preparing the business’s documents, making recommendations regarding the business’s cybersecurity program (separate from articulating audit findings), or implementing or maintaining the business’s cybersecurity program. (3) If a business uses an internal auditor, to maintain the auditor’s independence, the highest-ranking auditor must report directly to a member of the business’s executive management team who does not have direct responsibility for the business’s cybersecurity program. A member of the business’s executive management team who does not have direct responsibility for the business’s cybersecurity program must conduct the highest-ranking auditor’s performance evaluation, if any, and determine the auditor’s compensation. […]'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CCR-7124',
            '(a) Each calendar year that a business is required to complete a cybersecurity audit pursuant to this Article, it must submit to the Agency a written certification that the business completed the cybersecurity audit as required by this Article. (b) The business must submit the certification no later than April 1 following any year that the business is required to complete a cybersecurity audit. (c) The written certification must be completed by a member of the business’s executive management team who: (1) Is directly responsible for the business’s cybersecurity-audit compliance; (2) Has sufficient knowledge of the business’s cybersecurity audit to provide accurate information; and (3) Has the authority to submit the business’s certification to the Agency. (d) The written certification must be completed and submitted to the Agency via its website at https://cppa.ca.gov/. The certification must include: (1) The business’s name and point of contact for the business, including the contact’s name, phone number, and email address. (2) A statement that the business has completed the cybersecurity audit. (3) The time period covered by the cybersecurity audit, by month and year. (4) An electronically signed attestation to the following statement: “I attest that I meet the requirements of California Code of Regulations, Title 11, section 7124, subsection (c), to submit this certification. Under penalty of perjury under the laws of the state of California, I hereby declare that the information contained within and submitted with this certification is true and correct and that the business has not made any attempt to influence the auditor’s decisions or assessments regarding the cybersecurity audit.” (5) The name and business title of the person submitting the certification, and the date of the certification.'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CCR-7150',
            '(a) Every business whose processing of consumers’ personal information presents significant risk to consumers’ privacy as set forth in subsection (b) must conduct a risk assessment before initiating that processing. (b) Each of the following processing activities presents significant risk to consumers’ privacy: (1) Selling or sharing personal information. (2) Processing sensitive personal information. (A) A business that processes the sensitive personal information of its employees or independent contractors solely and specifically for purposes of administering compensation payments, determining and storing employment authorization, administering employment benefits, providing reasonable accommodation as required by law, or wage reporting as required by law, is not required to conduct a risk assessment for the processing of sensitive personal information for these purposes. Any other processing of consumers’ sensitive personal information is subject to the risk-assessment requirements set forth in this Article. (3) Using ADMT for a significant decision concerning a consumer. (4) Using automated processing to infer or extrapolate a consumer’s intelligence, ability, aptitude, performance at work, economic situation, health (including mental health), personal preferences, interests, reliability, predispositions, behavior, location, or movements, based upon systematic observation of that consumer when they are acting in their capacity as an educational program applicant, job applicant, student, employee, or independent contractor for the business. (5) Using automated processing to infer or extrapolate a consumer’s intelligence, ability, aptitude, performance at work, economic situation, health (including mental health), personal preferences, interests, reliability, predispositions, behavior, or movements, based upon that consumer’s presence in a sensitive location. […]'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CCR-7152',
            '(a) A business must conduct a risk assessment to determine whether the risks to consumers’ privacy from the processing of personal information outweigh the benefits to the consumer, the business, other stakeholders, and the public from that same processing. The risk assessment must: (1) Identify and document in a risk assessment report the business’s purpose for processing consumers’ personal information. The purpose must not be identified or described in generic terms, such as “to improve our services” or for “security purposes.” By contrast, if a business is “improving the service” by decreasing consumers’ wait times when processing their privacy rights requests, the business may identify this decrease of wait times to process privacy rights requests as the relevant purpose. (2) Identify and document in a risk assessment report the categories of personal information to be processed, including any categories of sensitive personal information. This must include the minimum personal information that is necessary to achieve the purpose of processing consumers’ personal information. (3) Identify and document in a risk assessment report the following operational elements of the processing: (A) The business’s planned method for collecting, using, disclosing, retaining, or otherwise processing personal information, and the sources of the personal information. (B) How long the business plans to retain each category of personal information, or if unknown, the criteria the business plans to use to determine that retention period. (C) The business’s method of interacting with the consumers whose personal information the business plans to process (e.g., via websites, applications, or offline) and the purpose of the interaction (e.g., to provide a good or service). (D) The approximate number of consumers whose personal information the business plans to process. […]'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CCR-7153',
            '(a) A business that makes ADMT available to another business (“recipient-business”) to make a significant decision as set forth in section 7150, subsection (b)(3), must provide to the recipient-business all facts available to the business that are necessary for the recipient-business to conduct its own risk assessment. (b) The requirements of this section apply only to ADMT trained using personal information.'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CCR-7154',
            '(a) The goal of a risk assessment is restricting or prohibiting the processing of personal information if the risks to privacy of the consumer outweigh the benefits resulting from processing to the consumer, the business, other stakeholders, and the public.'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CCR-7156',
            '(a) A business may conduct a single risk assessment for a comparable set of processing activities. A “comparable set of processing activities” that can be addressed by a single risk assessment is a set of similar processing activities that present similar risks to consumers’ privacy. (1) For example, Business E sells toys to children and is considering using in-store paper forms to collect names, mailing addresses, and birthdays from children that visit their stores, and to use that information to mail a coupon and list of age-appropriate toys to each child during the child’s birth month and every November. Business E uses the same service providers and technology for each category of mailings across all stores. Business E must conduct a risk assessment, including documenting required information in its risk assessment report, because it is processing sensitive personal information. Business E may use a single risk assessment for processing the personal information for the birthday mailing and November mailing across all stores because in each case it is collecting the same personal information in the same way for the purpose of sending coupons and age-appropriate toy lists to children, and this processing presents similar risks to consumers’ privacy. (b) A business may utilize a risk assessment that it has prepared for another purpose to meet the requirements in section 7152, provided that the risk assessment contains the information that must be included in, or is paired with the outstanding information necessary for, compliance with section 7152. (1) For example, Business F plans to sell consumers’ personal information. Business F conducts a risk assessment for that processing activity using a data protection assessment that is compliant with another state law. […]'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CCR-7157',
            '(a) Timing of Risk Assessment Submissions. (1) For risk assessments conducted in 2026 and 2027, the business must submit to the Agency the information required by subsection (b) no later than April 1, 2028. (2) For risk assessments conducted after 2027, the business must submit to the Agency the information required by subsection (b) no later than April 1 following any year during which the business conducted the risk assessments. For example, for risk assessments conducted in 2028, the business must submit to the Agency the information required by subsection (b) no later than April 1, 2029. (b) A business must submit to the Agency the following risk assessment information: (1) The business’s name and a point of contact for the business, including the contact’s name, phone number, and email address. (2) The time period covered by the submission, by month and year. (3) The number of risk assessments conducted or updated by the business during the time period covered by the submission, in total and for each of the processing activities identified in section 7150, subsection (b). (4) Whether the risk assessments conducted or updated by the business during the time period covered by the submission involved the processing of each of the categories of personal information and sensitive personal information identified in Civil Code section 1798.140, subdivisions (v)(1)(A)-(L), (ae)(1)(A)-(G), and (ae)(2)(A)-(C). (5) Attestation to the following statement: “I attest that the business has conducted a risk assessment for the processing activities set forth in California Code of Regulations, Title 11, section 7150, subsection (b), during the time period covered by this submission, and that I meet the requirements of section 7157, subsection (c). […]'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CCR-7200',
            '(a) A business that uses ADMT to make a significant decision concerning a consumer must comply with the requirements of this Article. (b) A business that uses ADMT for a significant decision prior to January 1, 2027, must be in compliance with the requirements of this Article no later than January 1, 2027. A business that uses ADMT on or after January 1, 2027, must be in compliance with the requirements of this Article any time it is using ADMT for a significant decision.'
        ),
        (
            'ccpa-cpra',
            '2026',
            'CCR-7220',
            '(a) A business that uses ADMT as set forth in section 7200, subsection (a), must provide consumers with a Pre-use Notice. The Pre-use Notice must inform consumers about the business’s use of ADMT and consumers’ rights to opt-out of ADMT and to access ADMT, as set forth in this section. A business may provide a Pre-use Notice in its Notice at Collection, provided that the Notice at Collection complies with, and includes the information required by, subsections (b) and (c). (b) The Pre-use Notice must: (1) Comply with section 7003, subsections (a)–(b). (2) Be presented prominently and conspicuously to the consumer at or before the point when the business collects the consumer’s personal information that the business plans to process using ADMT. If a business has already collected the consumer’s personal information for a different purpose and subsequently plans to process it using ADMT for the purpose set forth in section 7200, subsection (a), the business must provide a Pre-use Notice before processing the consumer’s personal information for that purpose. (3) Be presented in the manner in which the business primarily interacts with the consumer. (c) The Pre-use Notice must include the following: (1) A plain language explanation of the specific purpose for which the business plans to use the ADMT. The business must not describe the purpose in generic terms, such as “to make a significant decision” without further information, because this does not describe to the consumer the specific decision for which the business plans to use ADMT with respect to them. (2) A description of the consumer’s right to opt-out of ADMT and how the consumer can submit a request to opt-out of ADMT. […]'
        ),
        (
            'cmmc',
            '2.0-32cfr170',
            'MA.L2-3.7.3',
            'Discussion from NIST SP 800-171 Rev. 2 (3.7.3): This requirement addresses the information security aspects of system maintenance that are performed off-site and applies to all types of maintenance to any system component (including applications) conducted by a local or nonlocal entity (e.g., in-contract, warranty, in-house, software maintenance agreement). [SP 800-88] provides guidance on media sanitization.'
        ),
        (
            'eu-ai-act',
            '2024-1689-2026-07-27',
            'ART-6(3)',
            '3. By derogation from paragraph 2, an AI system referred to in Annex III shall not be considered to be high-risk where it does not pose a significant risk of harm to the health, safety or fundamental rights of natural persons, including by not materially influencing the outcome of decision making. The first subparagraph shall apply where any of the following conditions is fulfilled: (a) the AI system is intended to perform a narrow procedural task; (b) the AI system is intended to improve the result of a previously completed human activity; (c) the AI system is intended to detect decision-making patterns or deviations from prior decision-making patterns and is not meant to replace or influence the previously completed human assessment, without proper human review; or (d) the AI system is intended to perform a preparatory task to an assessment relevant for the purposes of the use cases listed in Annex III. Notwithstanding the first subparagraph, an AI system referred to in Annex III shall always be considered to be high-risk where the AI system performs profiling of natural persons.'
        ),
        (
            'eu-ai-act',
            '2024-1689-2026-07-27',
            'ART-9(4)-(5)',
            '4. The risk management measures referred to in paragraph 2, point (d), shall give due consideration to the effects and possible interaction resulting from the combined application of the requirements set out in this Section, with a view to minimising risks more effectively while achieving an appropriate balance in implementing the measures to fulfil those requirements. 5. The risk management measures referred to in paragraph 2, point (d), shall be such that the relevant residual risk associated with each hazard, as well as the overall residual risk of the high-risk AI systems is judged to be acceptable. In identifying the most appropriate risk management measures, the following shall be ensured: (a) elimination or reduction of risks identified and evaluated pursuant to paragraph 2 in as far as technically feasible through adequate design and development of the high-risk AI system; (b) where appropriate, implementation of adequate mitigation and control measures addressing risks that cannot be eliminated; (c) provision of information required pursuant to Article 13 and, where appropriate, training to deployers. With a view to eliminating or reducing risks related to the use of the high-risk AI system, due consideration shall be given to the technical knowledge, experience, education, the training to be expected by the deployer, and the presumable context in which the system is intended to be used.'
        ),
        (
            'eu-ai-act',
            '2024-1689-2026-07-27',
            'ART-25(2)',
            '2. Where the circumstances referred to in paragraph 1 occur, the provider that initially placed the AI system on the market or put it into service shall no longer be considered to be a provider of that specific AI system for the purposes of this Regulation. That initial provider shall closely cooperate with new providers and shall make available the necessary information and provide the reasonably expected technical access and other assistance that are required for the fulfilment of the obligations set out in this Regulation, in particular with regard to compliance with the conformity assessment of high-risk AI systems. In particular, the obligation laid down in the second subparagraph shall include, where relevant for the purposes specified therein, the following: (a) making available of technical documentation sufficient to assess compliance with the requirements laid down in Article 16; (b) informing the new providers about known limitations and failure modes; and (c) providing the new providers with targeted technical access, including for testing and validation. This paragraph shall not apply in cases where the initial provider has clearly specified that its AI system is not to be changed into a high-risk AI system and therefore does not fall under the obligation to cooperate with the new providers and hand over the documentation.'
        ),
        (
            'eu-ai-act',
            '2024-1689-2026-07-27',
            'ART-43(1)',
            '1. For high-risk AI systems listed in point 1 of Annex III, where, in demonstrating the compliance of a high-risk AI system with the requirements set out in Section 2, the provider has applied harmonised standards referred to in Article 40, or, where applicable, common specifications referred to in Article 41, the provider shall opt for one of the following conformity assessment procedures based on: (a) the internal control referred to in Annex VI; or (b) the assessment of the quality management system and the assessment of the technical documentation, with the involvement of a notified body, referred to in Annex VII. In demonstrating the compliance of a high-risk AI system with the requirements set out in Section 2, the provider shall follow the conformity assessment procedure set out in Annex VII where: (a) harmonised standards referred to in Article 40 do not exist, and common specifications referred to in Article 41 are not available; (b) the provider has not applied, or has applied only part of, the harmonised standard; (c) the common specifications referred to in point (a) exist, but the provider has not applied them; (d) one or more of the harmonised standards referred to in point (a) has been published with a restriction, and only on the part of the standard that was restricted. For the purposes of the conformity assessment procedure referred to in Annex VII, the provider may choose any of the notified bodies. However, where the high-risk AI system is intended to be put into service by law enforcement, immigration or asylum authorities or by Union institutions, bodies, offices or agencies, the market surveillance authority referred to in Article 74(8) or (9), as applicable, shall act as a notified body.'
        ),
        (
            'eu-cra',
            '2024-2847',
            'ART-14(7)',
            '7. The notifications referred to in paragraphs 1 and 3 of this Article shall be submitted via the single reporting platform referred to in Article 16 using one of the electronic notification end-points referred to in Article 16(1). The notification shall be submitted using the electronic notification end-point of the CSIRT designated as coordinator of the Member State where the manufacturers have their main establishment in the Union and shall be simultaneously accessible to ENISA. For the purposes of this Regulation, a manufacturer shall be considered to have its main establishment in the Union in the Member State where the decisions related to the cybersecurity of its products with digital elements are predominantly taken. If such a Member State cannot be determined, the main establishment shall be considered to be in the Member State where the manufacturer concerned has the establishment with the highest number of employees in the Union. Where a manufacturer has no main establishment in the Union, it shall submit the notifications referred to in paragraphs 1 and 3 using the electronic notification end-point of the CSIRT designated as coordinator in the Member State determined pursuant to the following order and based on the information available to the manufacturer: (a) the Member State in which the authorised representative acting on behalf of the manufacturer for the highest number of products with digital elements of that manufacturer is established; (b) the Member State in which the importer placing on the market the highest number of products with digital elements of that manufacturer is established; (c) the Member State in which the distributor making available on the market the highest number of products with digital elements of that manufacturer is established; (d) the Member State in which the highest number of users of products with digital elements of that manufacturer are located. […]'
        ),
        (
            'eu-dora',
            '2022-2554-l2-2024-2025',
            'DORA-ART-5(2)',
            '2. The management body of the financial entity shall define, approve, oversee and be responsible for the implementation of all arrangements related to the ICT risk management framework referred to in Article 6(1). For the purposes of the first subparagraph, the management body shall: (a) bear the ultimate responsibility for managing the financial entity’s ICT risk; (b) put in place policies that aim to ensure the maintenance of high standards of availability, authenticity, integrity and confidentiality, of data; (c) set clear roles and responsibilities for all ICT-related functions and establish appropriate governance arrangements to ensure effective and timely communication, cooperation and coordination among those functions; (d) bear the overall responsibility for setting and approving the digital operational resilience strategy as referred to in Article 6(8), including the determination of the appropriate risk tolerance level of ICT risk of the financial entity, as referred to in Article 6(8), point (b); (e) approve, oversee and periodically review the implementation of the financial entity’s ICT business continuity policy and ICT response and recovery plans, referred to, respectively, in Article 11(1) and (3), which may be adopted as a dedicated specific policy forming an integral part of the financial entity’s overall business continuity policy and response and recovery plan; (f) approve and periodically review the financial entity’s ICT internal audit plans, ICT audits and material modifications to them; (g) allocate and periodically review the appropriate budget to fulfil the financial entity’s digital operational resilience needs in respect of all types of resources, including relevant ICT security awareness programmes and digital operational resilience training referred to in Article 13(6), and ICT skills for all staff; […]'
        ),
        (
            'eu-dora',
            '2022-2554-l2-2024-2025',
            'DORA-ART-12(4)-(7)',
            '4. Financial entities, other than microenterprises, shall maintain redundant ICT capacities equipped with resources, capabilities and functions that are adequate to ensure business needs. Microenterprises shall assess the need to maintain such redundant ICT capacities based on their risk profile. 5. Central securities depositories shall maintain at least one secondary processing site endowed with adequate resources, capabilities, functions and staffing arrangements to ensure business needs. The secondary processing site shall be: (a) located at a geographical distance from the primary processing site to ensure that it bears a distinct risk profile and to prevent it from being affected by the event which has affected the primary site; (b) capable of ensuring the continuity of critical or important functions identically to the primary site, or providing the level of services necessary to ensure that the financial entity performs its critical operations within the recovery objectives; (c) immediately accessible to the financial entity’s staff to ensure continuity of critical or important functions in the event that the primary processing site has become unavailable. 6. In determining the recovery time and recovery point objectives for each function, financial entities shall take into account whether it is a critical or important function and the potential overall impact on market efficiency. Such time objectives shall ensure that, in extreme scenarios, the agreed service levels are met. 7. When recovering from an ICT-related incident, financial entities shall perform necessary checks, including any multiple checks and reconciliations, in order to ensure that the highest level of data integrity is maintained. These checks shall also be performed when reconstructing data from external stakeholders, in order to ensure that all data is consistent between systems.'
        ),
        (
            'eu-dora',
            '2022-2554-l2-2024-2025',
            'DORA-ART-16(1)',
            '1. Articles 5 to 15 of this Regulation shall not apply to small and non-interconnected investment firms, payment institutions exempted pursuant to Directive (EU) 2015/2366; institutions exempted pursuant to Directive 2013/36/EU in respect of which Member States have decided not to apply the option referred to in Article 2(4) of this Regulation; electronic money institutions exempted pursuant to Directive 2009/110/EC; and small institutions for occupational retirement provision. Without prejudice to the first subparagraph, the entities listed in the first subparagraph shall: (a) put in place and maintain a sound and documented ICT risk management framework that details the mechanisms and measures aimed at a quick, efficient and comprehensive management of ICT risk, including for the protection of relevant physical components and infrastructures; (b) continuously monitor the security and functioning of all ICT systems; (c) minimise the impact of ICT risk through the use of sound, resilient and updated ICT systems, protocols and tools which are appropriate to support the performance of their activities and the provision of services and adequately protect availability, authenticity, integrity and confidentiality of data in the network and information systems; (d) allow sources of ICT risk and anomalies in the network and information systems to be promptly identified and detected and ICT-related incidents to be swiftly handled; (e) identify key dependencies on ICT third-party service providers; (f) ensure the continuity of critical or important functions, through business continuity plans and response and recovery measures, which include, at least, back-up and restoration measures; (g) test, on a regular basis, the plans and measures referred to in point (f), as well as the effectiveness of the controls implemented in accordance with points (a) and (c); […]'
        ),
        (
            'eu-dora',
            '2022-2554-l2-2024-2025',
            'RTS-1774-ART-19',
            'Financial entities shall include in their human resource policy or other relevant policies all of the following ICT security related elements: (a) the identification and assignment of any specific ICT security responsibilities; (b) requirements for staff of the financial entity and of the ICT third-party service providers using or accessing ICT assets of the financial entity to: (i) be informed about, and adhere to, the financial entity’s ICT security policies, procedures, and protocols; (ii) be aware of the reporting channels put in place by the financial entity for the detection of anomalous behaviour, including, where applicable, the reporting channels established in line with Directive (EU) 2019/1937 of the European Parliament and of the Council; (iii) for the staff, to return to the financial entity, upon termination of employment, all ICT assets and tangible information assets in their possession that belong to the financial entity.'
        ),
        (
            'eu-dora',
            '2022-2554-l2-2024-2025',
            'RTS-1774-ART-22',
            'As part of the mechanisms to detect anomalous activities, including ICT network performance issues and ICT-related incidents, financial entities shall develop, document, and implement an ICT-related incident policy through which they shall: (a) document the ICT-related incident management process referred to in Article 17 of Regulation (EU) 2022/2554; (b) establish a list of relevant contacts with internal functions and external stakeholders that are directly involved in ICT operations security, including on: (i) the detection and monitoring of cyber threats; (ii) the detection of anomalous activities; (iii) vulnerability management; (c) establish, implement, and operate technical, organisational, and operational mechanisms to support the ICT-related incident management process, including mechanisms to enable a prompt detection of anomalous activities and behaviours in accordance with Article 23 of this Regulation; (d) retain all evidence relating to ICT-related incidents for a period that shall be no longer than necessary for the purposes for which the data are collected, commensurate with the criticality of the affected business functions, supporting processes, and ICT and information assets, in accordance with Article 15 of Commission Delegated Regulation (EU) 2024/1772 and with any applicable retention requirement pursuant to Union law; (e) establish and implement mechanisms to analyse significant or recurring ICT-related incidents and patterns in the number and the occurrence of ICT-related incidents. For the purposes of point (d), financial entities shall retain the evidence referred to in that point in a secure manner.'
        ),
        (
            'eu-dora',
            '2022-2554-l2-2024-2025',
            'RTS-301-ART-2',
            'Initial notifications as referred to in Article 19(4), point (a), of Regulation (EU) 2022/2554 shall contain at least all of the following specific information: (a) the incident reference code assigned by the financial entity; (b) the date of detection, time of detection, and classification of the incident pursuant to Article 8 of Commission Delegated Regulation (EU) 2024/1772; (c) a description of the ICT-related incident; (d) the criteria, laid down in Articles 1 to 8 of Delegated Regulation (EU) 2024/1772, on the basis of which the financial entity classified the ICT-related incident as major; (e) the Members States that are impacted by the ICT-related incident; (f) information on how the ICT-related incident was discovered; (g) where available, information about the origin of the ICT-related incident; (h) information about whether the financial entity has activated a business continuity plan; (i) where applicable, information about the reclassification of the ICT-related incident from major to non-major; (j) where available, any other relevant information.'
        ),
        (
            'eu-dora',
            '2022-2554-l2-2024-2025',
            'ITS-302-ART-1',
            '1. Financial entities shall use the template laid down in Annex I to submit the initial notification, the intermediate report, and the final report referred to in Article 19(4) of Regulation (EU) 2022/2554 as follows: (a) financial entities that submit an initial notification shall complete the data fields of the template which correspond to the information to be provided in accordance with Article 2 of Commission Delegated Regulation (EU) 2025/301, and may, where they already have that information, complete those data fields the completion of which is not required for an initial notification but is required for an intermediate or final report; (b) financial entities that submit an intermediate report shall complete the data fields of the template which correspond to the information to be provided in accordance with Article 3 of Delegated Regulation (EU) 2025/301 and may, where they already have the relevant information, complete data fields the completion of which is not required for the intermediate report, but is required for the final report. (c) financial entities that submit a final report shall complete the data fields of the template which correspond to the information to be provided in accordance with Article 4 of Delegated Regulation (EU) 2025/301. 2. Financial entities shall ensure that the information contained in the initial notification, and in the intermediate and final report, is complete and accurate. 3. Financial entities shall provide estimated values based on other available data and information, to the extent possible, where accurate data are not available at the time of reporting for the initial notification or the intermediate report. 4. When submitting an intermediate or final report, financial entities shall use the template laid down in Annex I to submit all required information and update, where applicable, the information that was previously provided in the initial notification or in the intermediate report. 5. […]'
        ),
        (
            'eu-dora',
            '2022-2554-l2-2024-2025',
            'ITS-302-ART-7',
            '1. A third-party service provider to whom reporting obligations have been outsourced as referred to in Article 19(5) of Regulation (EU) 2022/2554 may use the template set out in Annex I to this Regulation to provide aggregated information about a major ICT-related incident impacting multiple financial entities in one single notification or report, and submit that notification or report to the competent authority on behalf of all impacted financial entities, provided that all of the following conditions are met: (a) the major ICT-related incident to be reported originates from or is being caused by a third-party ICT service provider; (b) that third-party service provider provides the relevant ICT service to more than one financial entity, or to a group; (c) the ICT-related incident is classified as major by each financial entity covered in the aggregated notification or report; (d) the major ICT-related incident affects financial entities within a single Member State and the aggregated report relates to financial entities which are supervised by the same competent authority; (e) competent authorities have explicitly permitted this type of financial entities to aggregate their reporting. 2. Paragraph 1 shall not apply to credit institutions that are considered to be of significant relevance as referred to in Article 2 point (16) of Regulation (EU) No 468/2014 of the European Central Bank, operators of trading venues, and central counterparties, which shall only use the template in Annex I to submit major ICT-related incident notifications or reports individually to their competent authority. 3. Where competent authorities require information on the individual impact of the major ICT-related incident on a single financial entity, upon request of the competent authority, the financial entity shall submit an individual notification or a report on the major ICT-related incident.'
        ),
        (
            'eu-dora',
            '2022-2554-l2-2024-2025',
            'DORA-ART-28(7)-(8)',
            '7. Financial entities shall ensure that contractual arrangements on the use of ICT services may be terminated in any of the following circumstances: (a) significant breach by the ICT third-party service provider of applicable laws, regulations or contractual terms; (b) circumstances identified throughout the monitoring of ICT third-party risk that are deemed capable of altering the performance of the functions provided through the contractual arrangement, including material changes that affect the arrangement or the situation of the ICT third-party service provider; (c) ICT third-party service provider’s evidenced weaknesses pertaining to its overall ICT risk management and in particular in the way it ensures the availability, authenticity, integrity and, confidentiality, of data, whether personal or otherwise sensitive data, or non-personal data; (d) where the competent authority can no longer effectively supervise the financial entity as a result of the conditions of, or circumstances related to, the respective contractual arrangement. 8. For ICT services supporting critical or important functions, financial entities shall put in place exit strategies. […] Financial entities shall ensure that they are able to exit contractual arrangements without: (a) disruption to their business activities, (b) limiting compliance with regulatory requirements, (c) detriment to the continuity and quality of services provided to clients. […]'
        ),
        (
            'eu-dora',
            '2022-2554-l2-2024-2025',
            'DORA-ART-30(2)',
            '2. The contractual arrangements on the use of ICT services shall include at least the following elements: (a) a clear and complete description of all functions and ICT services to be provided by the ICT third-party service provider, indicating whether subcontracting of an ICT service supporting a critical or important function, or material parts thereof, is permitted and, when that is the case, the conditions applying to such subcontracting; (b) the locations, namely the regions or countries, where the contracted or subcontracted functions and ICT services are to be provided and where data is to be processed, including the storage location, and the requirement for the ICT third-party service provider to notify the financial entity in advance if it envisages changing such locations; (c) provisions on availability, authenticity, integrity and confidentiality in relation to the protection of data, including personal data; (d) provisions on ensuring access, recovery and return in an easily accessible format of personal and non-personal data processed by the financial entity in the event of the insolvency, resolution or discontinuation of the business operations of the ICT third-party service provider, or in the event of the termination of the contractual arrangements; (e) service level descriptions, including updates and revisions thereof; (f) the obligation of the ICT third-party service provider to provide assistance to the financial entity at no additional cost, or at a cost that is determined ex-ante, when an ICT incident that is related to the ICT service provided to the financial entity occurs; (g) the obligation of the ICT third-party service provider to fully cooperate with the competent authorities and the resolution authorities of the financial entity, including persons appointed by them; […]'
        ),
        (
            'eu-dora',
            '2022-2554-l2-2024-2025',
            'ITS-2956-B_99.01',
            'Definitions from entities making use of the ICT Services. This template captures entity-internal explanations, meanings, and definitions of the closed set of indicators used by the financial entity in the register of information. Example : In template B_07.01 the financial entity shall provide an indication of the impact of discontinuation of the ICT services by using a closed set of options (low, medium, high). In template B_99.01 the financial entity shall specify the meaning of those options. PART 2 TEMPLATE-SPECIFIC INSTRUCTIONS Instructions to complete template B_01.01 — Financial entity maintaining the register of information Identify the financial entity maintaining and updating the register of information. Column Code Column Name Type Fill-in Instruction Fill-in Option B_01.01.0010 LEI of the financial entity maintaining the register of information Alphanumerical Identify the financial entity maintaining and updating the register of information using the LEI, 20-character, alpha-numeric code based on the ISO 17442 standard Mandatory B_01.01.0020 Name of the financial entity Alphanumerical Legal name of the financial entity maintaining and updating the register of information Mandatory B_01.01.0030 Country of the financial entity Country Identify the ISO 3166–1 alpha–2 code of the country where the license or the registration of the entity reported in the register of information has been issued. Mandatory B_01.01.0040 Type of financial entity Closed set of options Identify the type of financial entity using one of the options in the following closed list: 1. credit institutions; 2. payment institutions, including payment institutions exempted pursuant to Directive (EU) 2015/2366 of the European Parliament and of the Council; 3. account information service providers; 4. electronic money institutions, including electronic money institutions exempted pursuant to Directive 2009/110/EC of the European Parliament and of the Council; 5. […]'
        ),
        (
            'fr-hds',
            '2.0',
            'EXI 09',
            'Include protection of the health data customers entrust to the host, and compliance with GDPR obligations, in the security objectives.'
        ),
        (
            'nydfs-500',
            '23nycrr500-2023',
            '500.10(a)(1)',
            'In addition to the requirements set forth in section 500.4(a) of this Part, each covered entity shall: … utilize qualified cybersecurity personnel of the covered entity, an affiliate or a third-party service provider sufficient to manage the covered entity’s cybersecurity risks and to perform or oversee the performance of the core cybersecurity functions specified in section 500.2(b)(1)–(6) of this Part;'
        ),
        (
            'tr-big-rehberi',
            '1.1-2026-03',
            '3.1.4.9',
            'Kurum politikaları ile belirlenmiş olan risk içeren izinsiz ve/veya çalıştırılabilir dosya türleri içeren e-posta veya e-posta ekleri engellenmelidir.'
        ),
        (
            'tr-big-rehberi',
            '1.1-2026-03',
            '3.1.4.15',
            'Sadece kurum tarafından onaylı internet tarayıcısı ve e-posta istemcisi eklentileri kullanılmalıdır.'
        ),
        (
            'tr-big-rehberi',
            '1.1-2026-03',
            '3.1.4.17',
            'Kurum politikalarına göre gizlilik dereceli bilgi/veri içeren e-posta alışverişleri şifreli ve imzalı olarak yapılmalıdır. E-posta alışverişleri şifreli ve imzalı olarak yapıldığı durumda kullanılan sertifikalar kuruma özel olarak üretilmelidir.'
        ),
        (
            'tr-big-rehberi',
            '1.1-2026-03',
            '5.3.1.17',
            'Sunucu tarafında koruyucu HTTP başlıkları (X-Frame-Options, Strict-Transport-Security vb.) yapılandırılmalıdır.'
        ),
        (
            'tr-kvkk',
            '6698-2024',
            'SYA-12',
            '(1) When the data subject requests erasure or destruction of his/her personal data from the data controller, pursuant to Article 11 and 13 of the Law; a) In the event that all of the conditions for the processing no longer exist; the data controller shall erase, destruct or anonymize the mentioned personal data which are subject to the request. The data controller shall act on the request of the data subject at the latest within thirty days and inform the data subject. b) In the event that all of the conditions for the processing no longer exist and the personal data which are subject to the request have been transferred to any third party; the data controller shall notify the third party of such request and ensure the performance of necessary operations by the third party within the scope of this By-Law. c) In the event that all of the conditions for the processing have not disappeared completely, the request may be rejected by the data controller in accordance with the Article 13(3) of the Law together with its justified grounds and such rejection shall be communicated to the data subject in writing or by electronic means at the latest within thirty days.'
        ),
        (
            'tr-kvkk',
            '6698-2024',
            'MADDE-11-C',
            '(1) Each person has the right to request to the data controller about him/her; … c) to learn the purpose of the processing of his/her personal data and whether these personal data are used in compliance with the purpose,'
        ),
        (
            'tr-kvkk',
            '6698-2024',
            'MADDE-12-5',
            '(5) In case the data processed are obtained by others by unlawful means, the data controller shall communicate the breach to the data subject and notify it to the Board within the shortest time. Where necessary, the Board may announce such breach at its official website or through in any other way it deems appropriate.'
        ),
        (
            'tr-kvkk',
            '6698-2024',
            'MADDE-16',
            '(1) Under the supervision of the Board, the Data Controllers’ Registry shall be kept by the Presidency and be made publicly available. (2) Natural or legal persons who process personal data shall register with the Data Controllers’ Registry prior to the start of data processing. However, by taking into account the objective criteria set by the Board such as the nature and quantity of the data processed, that data processing is laid down in a law, or transferring the data to third parties, the Board may provide derogation from the obligation of registration with the Data Controllers’ Registry. (3) Application for registration with the Data Controllers’ Registry shall be made with a notification including: a) The identity and address of the data controller and of its representative, if any, b) The purpose for which the personal data will be processed, c) The explanations relating to group(s) of persons subject to the data and the data categories of these persons, ç) The recipients or groups of recipients to whom the personal data may be transferred, d) The personal data which are envisaged to be transferred abroad, e) The measures taken concerning the security of personal data. f) The maximum storage period necessary for the purpose for which personal data are processed. (4) Any changes in the information given pursuant to the third paragraph shall be immediately notified to the Presidency (5) Other procedures and principles relating to the Data Controllers’ Registry shall be laid down through a by-law.'
        )
),
roles(framework, edition, identifier, role) AS (
    VALUES
        (
            'eu-dora',
            '2022-2554-l2-2024-2025',
            'DORA-ART-11(7)-(9)',
            'financial_entity_standard'
        ),
        (
            'eu-dora',
            '2022-2554-l2-2024-2025',
            'DORA-ART-12(4)-(7)',
            'financial_entity_standard'
        ),
        (
            'eu-dora',
            '2022-2554-l2-2024-2025',
            'RTS-1772-ART-8',
            'financial_entity'
        ),
        (
            'eu-dora',
            '2022-2554-l2-2024-2025',
            'DORA-ART-24',
            'financial_entity_non_micro'
        )
),
unchanged_packs AS (
    SELECT
        pack.workspace_id,
        pack.id AS pack_id,
        pack.framework,
        pack.edition,
        updated.new_digest
    FROM framework_packs AS pack
    JOIN pack_updates AS updated
      ON pack.origin = 'shipped'
     AND pack.framework = updated.framework
     AND pack.edition = updated.edition
     AND pack.content_digest = updated.old_digest
    WHERE (
        SELECT count(*)
        FROM framework_pack_requirements AS req
        WHERE req.workspace_id = pack.workspace_id
          AND req.pack_id = pack.id
    ) IN (0, updated.entry_count)
),
corrections AS (
    SELECT
        framework,
        edition,
        identifier,
        described.description,
        roles.role
    FROM descriptions AS described
    FULL JOIN roles USING (framework, edition, identifier)
),
updated_requirements AS (
    UPDATE framework_pack_requirements AS req
    SET description = coalesce(corrected.description, req.description),
        details = CASE
            WHEN corrected.role IS NULL THEN req.details
            ELSE req.details || jsonb_build_object('role', corrected.role)
        END
    FROM unchanged_packs AS target
    JOIN corrections AS corrected
      ON corrected.framework = target.framework
     AND corrected.edition = target.edition
    WHERE req.workspace_id = target.workspace_id
      AND req.pack_id = target.pack_id
      AND req.identifier = corrected.identifier
    RETURNING req.workspace_id, req.pack_id
)
UPDATE framework_packs AS pack
SET content_digest = target.new_digest
FROM unchanged_packs AS target
WHERE pack.workspace_id = target.workspace_id
  AND pack.id = target.pack_id;
